"""Hash-chained, digitally signed append-only audit log."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ffts import config
from ffts.config import GENESIS_HASH
from ffts.crypto_utils import ensure_key_pair, sha256_canonical, sign_hash, verify_signature


@dataclass
class AuditEntry:
    timestamp: str
    event_type: str
    document_id: str | None
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditEntry:
        return cls(**data)


def _payload_without_chain(event_type: str, document_id: str | None, details: dict) -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "document_id": document_id,
        "details": details,
    }


def _compute_entry_hash(payload: dict, prev_hash: str) -> str:
    body = {**payload, "prev_hash": prev_hash}
    return sha256_canonical(body)


def _last_entry_hash() -> str:
    entries = load_entries()
    if not entries:
        return GENESIS_HASH
    return entries[-1].entry_hash


def append_event(
    event_type: str,
    document_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEntry:
    private_key, _ = ensure_key_pair()
    prev_hash = _last_entry_hash()
    payload = _payload_without_chain(event_type, document_id, details or {})
    entry_hash = _compute_entry_hash(payload, prev_hash)
    signature = sign_hash(entry_hash, private_key)

    entry = AuditEntry(
        timestamp=payload["timestamp"],
        event_type=event_type,
        document_id=document_id,
        details=payload["details"],
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        signature=signature,
    )

    config.AUDIT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with config.AUDIT_LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry.to_dict(), sort_keys=True) + "\n")
    return entry


def load_entries() -> list[AuditEntry]:
    if not config.AUDIT_LOG_FILE.exists():
        return []
    entries: list[AuditEntry] = []
    with config.AUDIT_LOG_FILE.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(AuditEntry.from_dict(json.loads(line)))
    return entries


def verify_log() -> tuple[bool, list[str]]:
    """Recompute hash chain and verify signatures. Returns (ok, issues)."""
    _, public_key = ensure_key_pair()
    entries = load_entries()
    issues: list[str] = []
    expected_prev = GENESIS_HASH

    for i, entry in enumerate(entries, start=1):
        payload = {
            "timestamp": entry.timestamp,
            "event_type": entry.event_type,
            "document_id": entry.document_id,
            "details": entry.details,
        }
        recomputed = _compute_entry_hash(payload, entry.prev_hash)

        if entry.prev_hash != expected_prev:
            issues.append(
                f"Entry {i}: prev_hash mismatch (chain broken — tampering or reordering detected)"
            )

        if recomputed != entry.entry_hash:
            issues.append(f"Entry {i}: entry_hash mismatch (event data was modified)")

        if not verify_signature(entry.entry_hash, entry.signature, public_key):
            issues.append(f"Entry {i}: invalid digital signature (forgery suspected)")

        expected_prev = entry.entry_hash

    return len(issues) == 0, issues
