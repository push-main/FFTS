"""SHA-256 fingerprinting and RSA digital signatures."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes, PublicKeyTypes

from ffts import config


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(payload: dict) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(encoded)


def ensure_key_pair() -> tuple[PrivateKeyTypes, PublicKeyTypes]:
    config.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    if config.PRIVATE_KEY_FILE.exists() and config.PUBLIC_KEY_FILE.exists():
        return load_key_pair()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    config.PRIVATE_KEY_FILE.write_bytes(private_pem)
    config.PUBLIC_KEY_FILE.write_bytes(public_pem)
    return private_key, private_key.public_key()


def load_key_pair() -> tuple[PrivateKeyTypes, PublicKeyTypes]:
    private_key = serialization.load_pem_private_key(
        config.PRIVATE_KEY_FILE.read_bytes(), password=None
    )
    public_key = serialization.load_pem_public_key(config.PUBLIC_KEY_FILE.read_bytes())
    return private_key, public_key


def sign_hash(entry_hash: str, private_key: PrivateKeyTypes) -> str:
    signature = private_key.sign(
        bytes.fromhex(entry_hash),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return signature.hex()


def verify_signature(entry_hash: str, signature_hex: str, public_key: PublicKeyTypes) -> bool:
    try:
        public_key.verify(
            bytes.fromhex(signature_hex),
            bytes.fromhex(entry_hash),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False
