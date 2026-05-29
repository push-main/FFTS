# Forensic Document Tracking System (FFTS)

Cryptographically enforced document integrity with tamper-evident audit logs. Built for applied cryptography coursework — demonstrates hash chaining and digital signatures without a blockchain.

## Features

| Capability | Mechanism |
|------------|-----------|
| Document integrity | SHA-256 fingerprint per file |
| Tamper detection | Re-hash on view; mismatch flags modification |
| Audit trail | Append-only log with hash chain |
| Log authenticity | RSA-PSS signatures on each entry |
| Lifecycle | `ACTIVE` → `REVOKED` on delete (history kept) |

## Setup

```bash
cd FFTS
python -m venv .venv
.venv\Scripts\activate   # Windows
pip install -r requirements.txt
```

On first run, an RSA key pair is generated under `keys/` (gitignored).

## Web UI

```bash
python run_web.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your browser. The UI supports upload, verify, view, revoke, and live audit-log verification — same backend as the CLI.

## Commands

```bash
# Upload — fingerprint, ID, signed UPLOAD event
python main.py upload <file>

# View — integrity check + signed VIEW event (ACTIVE only)
python main.py view <document_id>

# Verify — match file hash against registry (leaked copy check)
python main.py verify <file>

# Delete — revoke, remove file, signed DELETE event
python main.py delete <document_id>

# Check log — verify chain + signatures
python main.py check log
```

## Project layout

```
FFTS/
├── main.py              # CLI
├── run_web.py           # Web UI server
├── web/                 # Flask app + static frontend
├── ffts/
│   ├── crypto_utils.py  # SHA-256, RSA sign/verify
│   ├── audit_log.py     # Hash-chained audit entries
│   ├── document_store.py
│   └── config.py
├── data/                # Created at runtime (gitignored)
│   ├── documents/
│   ├── metadata.json
│   └── audit.log
└── keys/                # Generated at runtime (gitignored)
```

## Security model

- All interactions go through this application layer.
- Each audit entry links to the previous via `prev_hash` → `entry_hash`.
- Forging or reordering entries breaks chain verification.
- Re-signing the entire log without the private key fails signature checks.

## Limitations

- Does not prevent copying or screenshots.
- Auditing only within this controlled app.
- Not for OS-level monitoring.
- Intended for small organizational use.

## Tests

```bash
pip install pytest
pytest tests/ -v
```
