"""Integration tests for the Forensic Document Tracking System."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
import pytest

import ffts.config as config
from ffts.audit_log import append_event, load_entries, verify_log
from ffts.document_store import delete_document, upload_document, verify_file, view_document


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data = tmp_path / "data"
    keys = tmp_path / "keys"
    docs = data / "documents"
    docs.mkdir(parents=True)
    keys.mkdir(parents=True)

    monkeypatch.setattr(config, "DATA_DIR", data)
    monkeypatch.setattr(config, "DOCUMENTS_DIR", docs)
    monkeypatch.setattr(config, "METADATA_FILE", data / "metadata.json")
    monkeypatch.setattr(config, "AUDIT_LOG_FILE", data / "audit.log")
    monkeypatch.setattr(config, "KEYS_DIR", keys)
    monkeypatch.setattr(config, "PRIVATE_KEY_FILE", keys / "private.pem")
    monkeypatch.setattr(config, "PUBLIC_KEY_FILE", keys / "public.pem")
    yield tmp_path


def test_upload_view_verify_delete_flow(isolated_env: Path):
    sample = isolated_env / "secret.txt"
    sample.write_text("forensic evidence", encoding="utf-8")

    record = upload_document(sample)
    assert record.state == "ACTIVE"

    ok, msg, _ = view_document(record.document_id)
    assert ok and "verified" in msg.lower()

    copy = isolated_env / "copy.txt"
    shutil.copy(sample, copy)
    ok, msg, matched = verify_file(copy)
    assert ok and matched is not None

    ok, msg = delete_document(record.document_id)
    assert ok

    ok, msg, _ = view_document(record.document_id)
    assert not ok and "REVOKED" in msg


def test_tamper_detection_on_view(isolated_env: Path):
    sample = isolated_env / "doc.pdf"
    sample.write_bytes(b"%PDF-1.4 original")
    record = upload_document(sample)

    stored = isolated_env / record.stored_path
    stored.write_bytes(b"%PDF-1.4 TAMPERED")

    ok, msg, _ = view_document(record.document_id)
    assert not ok and "TAMPERING" in msg


def test_audit_chain_and_signatures(isolated_env: Path):
    sample = isolated_env / "a.txt"
    sample.write_text("a", encoding="utf-8")
    upload_document(sample)

    ok, issues = verify_log()
    assert ok and issues == []
    assert len(load_entries()) >= 1


def test_tampered_audit_log_detected(isolated_env: Path):
    append_event("TEST", details={"note": "genesis test"})
    entries = load_entries()
    assert len(entries) == 1

    log_path = config.AUDIT_LOG_FILE
    lines = log_path.read_text(encoding="utf-8").strip().split("\n")
    tampered = json.loads(lines[0])
    tampered["event_type"] = "FORGED"
    lines[0] = json.dumps(tampered, sort_keys=True)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, issues = verify_log()
    assert not ok
    assert any("mismatch" in i.lower() or "signature" in i.lower() for i in issues)
