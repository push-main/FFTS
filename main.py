#!/usr/bin/env python3
"""Forensic Document Tracking System — CLI entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ffts.audit_log import load_entries, verify_log
from ffts.document_store import delete_document, upload_document, verify_file, view_document


def cmd_upload(args: argparse.Namespace) -> int:
    path = Path(args.file).resolve()
    try:
        record = upload_document(path)
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    print("Upload successful.")
    print(f"  Document ID : {record.document_id}")
    print(f"  Filename    : {record.original_filename}")
    print(f"  SHA-256     : {record.content_hash}")
    print(f"  State       : {record.state}")
    return 0


def cmd_view(args: argparse.Namespace) -> int:
    ok, message, record = view_document(args.document_id)
    if record:
        print(f"Document: {record.original_filename} ({record.document_id})")
        print(f"State: {record.state}")
    print(message)
    return 0 if ok else 1


def cmd_verify(args: argparse.Namespace) -> int:
    path = Path(args.file).resolve()
    try:
        ok, message, record = verify_file(path)
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    print(message)
    if record:
        print(f"  Registered as: {record.original_filename}")
        print(f"  Uploaded at  : {record.uploaded_at}")
    return 0 if ok else 1


def cmd_delete(args: argparse.Namespace) -> int:
    ok, message = delete_document(args.document_id)
    print(message)
    return 0 if ok else 1


def cmd_check_log(_: argparse.Namespace) -> int:
    ok, issues = verify_log()
    entries = load_entries()
    print(f"Audit log entries: {len(entries)}")
    if ok:
        print("Audit log integrity: VERIFIED")
        print("  - Hash chain intact")
        print("  - All digital signatures valid")
        return 0
    print("Audit log integrity: FAILED", file=sys.stderr)
    for issue in issues:
        print(f"  - {issue}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Forensic Document Tracking System — cryptographically enforced integrity.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_upload = sub.add_parser("upload", help="Upload a document and register its fingerprint")
    p_upload.add_argument("file", help="Path to the file to upload")
    p_upload.set_defaults(func=cmd_upload)

    p_view = sub.add_parser("view", help="View a document and verify integrity")
    p_view.add_argument("document_id", help="Document UUID")
    p_view.set_defaults(func=cmd_view)

    p_verify = sub.add_parser("verify", help="Verify authenticity of a file by hash")
    p_verify.add_argument("file", help="Path to the file to verify")
    p_verify.set_defaults(func=cmd_verify)

    p_delete = sub.add_parser("delete", help="Revoke a document (preserves audit trail)")
    p_delete.add_argument("document_id", help="Document UUID")
    p_delete.set_defaults(func=cmd_delete)

    p_check = sub.add_parser("check", help="Audit log verification")
    check_sub = p_check.add_subparsers(dest="check_command", required=True)
    p_log = check_sub.add_parser("log", help="Verify hash chain and signatures")
    p_log.set_defaults(func=cmd_check_log)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
