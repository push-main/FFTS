"""Flask web server for the Forensic Document Tracking System."""

from __future__ import annotations

import tempfile
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from ffts.audit_log import load_entries, verify_log
from ffts.document_store import (
    delete_document,
    get_document,
    list_documents,
    upload_document,
    verify_file,
    view_document,
)

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB


def _record_payload(record) -> dict:
    return record.to_dict()


@app.route("/")
def index():
    return render_template("index.html")


@app.get("/api/documents")
def api_list_documents():
    return jsonify({"documents": [_record_payload(r) for r in list_documents()]})


@app.get("/api/documents/<document_id>")
def api_get_document(document_id: str):
    record = get_document(document_id)
    if record is None:
        return jsonify({"error": "Document not found"}), 404
    return jsonify({"document": _record_payload(record)})


@app.post("/api/upload")
def api_upload():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    uploaded = request.files["file"]
    if not uploaded.filename:
        return jsonify({"error": "Empty filename"}), 400

    filename = secure_filename(uploaded.filename)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir) / filename
        uploaded.save(tmp_path)
        try:
            record = upload_document(tmp_path)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    return jsonify(
        {
            "ok": True,
            "message": "Upload successful.",
            "document": _record_payload(record),
        }
    )


@app.post("/api/documents/<document_id>/view")
def api_view(document_id: str):
    ok, message, record = view_document(document_id)
    return jsonify(
        {
            "ok": ok,
            "message": message,
            "document": _record_payload(record) if record else None,
        }
    ), 200 if ok else 409


@app.post("/api/verify")
def api_verify():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    uploaded = request.files["file"]
    if not uploaded.filename:
        return jsonify({"error": "Empty filename"}), 400

    filename = secure_filename(uploaded.filename)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir) / filename
        uploaded.save(tmp_path)
        try:
            ok, message, record = verify_file(tmp_path)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400

    return jsonify(
        {
            "ok": ok,
            "message": message,
            "document": _record_payload(record) if record else None,
        }
    )


@app.delete("/api/documents/<document_id>")
def api_delete(document_id: str):
    ok, message = delete_document(document_id)
    status = 200 if ok else 404
    return jsonify({"ok": ok, "message": message}), status


@app.get("/api/audit")
def api_audit():
    ok, issues = verify_log()
    entries = [e.to_dict() for e in load_entries()]
    return jsonify(
        {
            "verified": ok,
            "issues": issues,
            "entries": entries,
            "count": len(entries),
        }
    )


def main() -> None:
    app.run(host="127.0.0.1", port=5000, debug=True)


if __name__ == "__main__":
    main()
