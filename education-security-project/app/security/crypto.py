"""Authenticated field-level encryption at rest (AES-256-GCM), with key-rotation readiness.

Keys come from the environment, never the code:

    FIELD_ENCRYPTION_KEYS = "kid1:<key>,kid2:<key>"   (first is primary; the rest decrypt old data)
    FIELD_ENCRYPTION_KEY  = "<key>"                    (single key, kid "0")

A <key> may be a url-safe base64 32-byte key (as `generate_key()` prints) or any passphrase, which is folded to
32 bytes with SHA-256. Every ciphertext carries the key id that produced it, so keys can be rotated: new writes
use the primary key while reads still find the old one, and `rotate()` re-encrypts a value under the primary key.

Token format (text):  g1:<kid>:<base64 nonce>:<base64 ciphertext+tag>
GCM authenticates both the ciphertext and the optional associated data (`aad`), so any tampering is detected on
decrypt (raises). This is for protecting sensitive fields (e.g. disciplinary notes, audit notes) and backups at
rest; it is not a substitute for the access-control and DLP layers that keep data from the wrong caller."""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = "g1"
_NONCE = 12


class CryptoError(Exception):
    pass


def generate_key() -> str:
    """A fresh url-safe base64 AES-256 key, for FIELD_ENCRYPTION_KEY(S)."""
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


def _coerce(raw: str) -> bytes:
    raw = raw.strip()
    try:
        k = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        if len(k) == 32:
            return k
    except (ValueError, Exception):  # noqa: BLE001
        pass
    return hashlib.sha256(raw.encode("utf-8")).digest()   # passphrase -> 32 bytes


def _keys() -> list[tuple[str, bytes]]:
    multi = os.getenv("FIELD_ENCRYPTION_KEYS")
    if multi:
        out = []
        for part in multi.split(","):
            if ":" in part:
                kid, val = part.split(":", 1)
                out.append((kid.strip(), _coerce(val)))
        if out:
            return out
    single = os.getenv("FIELD_ENCRYPTION_KEY")
    if single:
        return [("0", _coerce(single))]
    raise CryptoError("No encryption key configured: set FIELD_ENCRYPTION_KEY or FIELD_ENCRYPTION_KEYS.")


def _by_id() -> dict:
    return dict(_keys())


def _primary() -> tuple[str, bytes]:
    return _keys()[0]


# ---------------------------------------------------------------- bytes API
def encrypt_bytes(plaintext: bytes, aad: bytes = b"") -> bytes:
    kid, key = _primary()
    nonce = os.urandom(_NONCE)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    header = f"{VERSION}:{kid}:".encode()
    return header + nonce + ct


def decrypt_bytes(blob: bytes, aad: bytes = b"") -> bytes:
    try:
        ver, kid, rest = blob.split(b":", 2)
    except ValueError as e:
        raise CryptoError("not a crypto blob") from e
    if ver.decode() != VERSION:
        raise CryptoError(f"unknown crypto version {ver!r}")
    key = _by_id().get(kid.decode())
    if key is None:
        raise CryptoError(f"no key with id {kid.decode()!r} to decrypt this value")
    nonce, ct = rest[:_NONCE], rest[_NONCE:]
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except InvalidTag as e:
        raise CryptoError("authentication failed: the value or its context was tampered with") from e


# ---------------------------------------------------------------- field (text) API
def encrypt_field(plaintext: str, aad: str = "") -> str:
    kid, key = _primary()
    nonce = os.urandom(_NONCE)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return f"{VERSION}:{kid}:{base64.b64encode(nonce).decode()}:{base64.b64encode(ct).decode()}"


def decrypt_field(token: str, aad: str = "") -> str:
    parts = token.split(":", 3)
    if len(parts) != 4 or parts[0] != VERSION:
        raise CryptoError("not an encrypted field token")
    _, kid, nonce_b64, ct_b64 = parts
    key = _by_id().get(kid)
    if key is None:
        raise CryptoError(f"no key with id {kid!r} to decrypt this field")
    try:
        pt = AESGCM(key).decrypt(base64.b64decode(nonce_b64), base64.b64decode(ct_b64), aad.encode("utf-8"))
    except InvalidTag as e:
        raise CryptoError("authentication failed: the field or its context was tampered with") from e
    return pt.decode("utf-8")


def is_encrypted(token: str) -> bool:
    return isinstance(token, str) and token.startswith(VERSION + ":") and token.count(":") >= 3


def rotate(token: str, aad: str = "") -> str:
    """Re-encrypt a field under the current primary key (no-op content change)."""
    return encrypt_field(decrypt_field(token, aad), aad)
