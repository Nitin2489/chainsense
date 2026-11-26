"""AES-256-GCM sealing of stored record contents.

Key material lives in a file outside the repository (MCS_DATA_KEY_FILE).
Each ciphertext is bound by associated data to its client, nonce, batch and
leaf position, so ciphertexts cannot be swapped between rows undetected.
"""
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.records import encode_fields

_VERSION = b"\x01"
_NONCE_BYTES = 12
REPO_ROOT = Path(__file__).resolve().parent.parent


class IntegrityError(Exception):
    """Ciphertext failed authentication (tampered, moved or wrong key)."""


def record_aad(client_id: str, nonce: int, batch_id: int, leaf_index: int) -> bytes:
    return encode_fields(
        b"chainsense.sealed-record.v1",
        client_id.encode("utf-8"),
        str(nonce).encode("ascii"),
        str(batch_id).encode("ascii"),
        str(leaf_index).encode("ascii"),
    )


class RecordCipher:
    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("data key must be 32 bytes (AES-256)")
        self._aead = AESGCM(key)

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return _VERSION + nonce + self._aead.encrypt(nonce, plaintext, aad)

    def open(self, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < 1 + _NONCE_BYTES + 16 or blob[:1] != _VERSION:
            raise IntegrityError("malformed ciphertext")
        nonce = blob[1:1 + _NONCE_BYTES]
        try:
            return self._aead.decrypt(nonce, blob[1 + _NONCE_BYTES:], aad)
        except InvalidTag as exc:
            raise IntegrityError("ciphertext authentication failed") from exc


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def load_key_file(path, repo_root: Path = REPO_ROOT) -> bytes:
    """Load a 32-byte key stored as 64 hex characters. Refuses paths inside the repo."""
    if not path:
        raise RuntimeError("MCS_DATA_KEY_FILE is not set")
    resolved = Path(path).expanduser().resolve()
    if _inside(resolved, repo_root.resolve()):
        raise RuntimeError("Refusing to use a data key stored inside the repository")
    text = resolved.read_text(encoding="ascii").strip()
    key = bytes.fromhex(text)
    if len(key) != 32:
        raise RuntimeError("data key file must contain 64 hex characters")
    return key


def generate_key_file(path, repo_root: Path = REPO_ROOT) -> Path:
    resolved = Path(path).expanduser().resolve()
    if _inside(resolved, repo_root.resolve()):
        raise RuntimeError("Refusing to write a data key inside the repository")
    if resolved.exists():
        raise FileExistsError(f"{resolved} already exists")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(resolved, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(secrets.token_bytes(32).hex() + "\n")
    return resolved
