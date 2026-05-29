"""Document metadata, file storage, and lifecycle state."""

from __future__ import annotations

import json
import shutil
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from ffts.audit_log import append_event
from ffts import config
from ffts.crypto_utils import sha256_file


class DocumentState(str, Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


@dataclass
class DocumentRecord:
    document_id: str
    original_filename: str
    content_hash: str
    state: str
    uploaded_at: str
    stored_path: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DocumentRecord:
        return cls(**data)


def _ensure_dirs() -> None:
    config.DOCUMENTS_DIR.mkdir(parents=True, exist_ok=True)
    config.METADATA_FILE.parent.mkdir(parents=True, exist_ok=True)


def _load_metadata() -> dict[str, DocumentRecord]:
    if not config.METADATA_FILE.exists():
        return {}
    raw = json.loads(config.METADATA_FILE.read_text(encoding="utf-8"))
    return {k: DocumentRecord.from_dict(v) for k, v in raw.items()}


def _save_metadata(records: dict[str, DocumentRecord]) -> None:
    _ensure_dirs()
    data = {k: v.to_dict() for k, v in records.items()}
    config.METADATA_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def upload_document(source_path: Path) -> DocumentRecord:
    if not source_path.is_file():
        raise FileNotFoundError(f"File not found: {source_path}")

    content_hash = sha256_file(source_path)
    document_id = str(uuid.uuid4())
    stored_name = f"{document_id}_{source_path.name}"
    dest = config.DOCUMENTS_DIR / stored_name

    _ensure_dirs()
    shutil.copy2(source_path, dest)

    record = DocumentRecord(
        document_id=document_id,
        original_filename=source_path.name,
        content_hash=content_hash,
        state=DocumentState.ACTIVE.value,
        uploaded_at=datetime.now(timezone.utc).isoformat(),
        stored_path=str(dest.relative_to(config.METADATA_FILE.parent.parent)),
    )

    records = _load_metadata()
    records[document_id] = record
    _save_metadata(records)

    append_event(
        "UPLOAD",
        document_id=document_id,
        details={
            "filename": record.original_filename,
            "content_hash": content_hash,
        },
    )
    return record


def get_document(document_id: str) -> DocumentRecord | None:
    return _load_metadata().get(document_id)


def list_documents() -> list[DocumentRecord]:
    records = list(_load_metadata().values())
    records.sort(key=lambda r: r.uploaded_at, reverse=True)
    return records


def find_by_hash(content_hash: str) -> DocumentRecord | None:
    for record in _load_metadata().values():
        if record.content_hash == content_hash and record.state == DocumentState.ACTIVE.value:
            return record
    return None


def view_document(document_id: str) -> tuple[bool, str, DocumentRecord | None]:
    record = get_document(document_id)
    if record is None:
        return False, "Document ID not found.", None

    if record.state == DocumentState.REVOKED.value:
        return False, "Document has been REVOKED and cannot be viewed.", record

    stored = config.METADATA_FILE.parent.parent / record.stored_path
    if not stored.is_file():
        return False, "Stored file missing from vault.", record

    current_hash = sha256_file(stored)
    if current_hash != record.content_hash:
        return (
            False,
            "TAMPERING DETECTED: file hash does not match stored fingerprint.",
            record,
        )

    append_event("VIEW", document_id=document_id, details={"content_hash": current_hash})
    return True, "Document integrity verified.", record


def verify_file(source_path: Path) -> tuple[bool, str, DocumentRecord | None]:
    if not source_path.is_file():
        raise FileNotFoundError(f"File not found: {source_path}")

    content_hash = sha256_file(source_path)
    record = find_by_hash(content_hash)
    if record:
        return True, f"Authentic document matched (ID: {record.document_id}).", record
    return False, "Unrecognized or modified file — no matching active fingerprint.", None


def delete_document(document_id: str) -> tuple[bool, str]:
    records = _load_metadata()
    record = records.get(document_id)
    if record is None:
        return False, "Document ID not found."

    if record.state == DocumentState.REVOKED.value:
        return False, "Document is already REVOKED."

    stored = config.METADATA_FILE.parent.parent / record.stored_path
    if stored.is_file():
        stored.unlink()

    record.state = DocumentState.REVOKED.value
    records[document_id] = record
    _save_metadata(records)

    append_event(
        "DELETE",
        document_id=document_id,
        details={"original_filename": record.original_filename},
    )
    return True, "Document revoked; file removed. Audit history preserved."
