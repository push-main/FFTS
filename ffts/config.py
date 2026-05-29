from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DOCUMENTS_DIR = DATA_DIR / "documents"
METADATA_FILE = DATA_DIR / "metadata.json"
AUDIT_LOG_FILE = DATA_DIR / "audit.log"
KEYS_DIR = PROJECT_ROOT / "keys"
PRIVATE_KEY_FILE = KEYS_DIR / "private.pem"
PUBLIC_KEY_FILE = KEYS_DIR / "public.pem"

GENESIS_HASH = "0" * 64
