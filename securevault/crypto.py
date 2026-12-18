"""
Cryptographic core of SecureVault.

Design summary (why different algorithms for different jobs):

  * Passwords      -> Argon2id (slow, memory-hard, one-way)          [auth.py]
  * Records at rest-> AES-256-GCM envelope encryption (fast, AEAD)   [this file]
  * Searching PII  -> HMAC-SHA256 "blind index" (deterministic, keyed)
  * Loan decisions -> Ed25519 digital signatures (asymmetric: anyone holding
                      the PUBLIC key - e.g. an external regulator - can verify,
                      but only the server can sign)
  * Audit log      -> HMAC-SHA256 hash chain                          [audit.py]
  * Session cookie -> HMAC-SHA256 tag over a random 256-bit id        [auth.py]
  * In transit     -> TLS 1.2+/1.3 with an ECDSA P-256 certificate    [scripts/generate_tls_cert.py]

Envelope encryption:
  Every encrypted value gets its OWN random 256-bit data key (DEK). The DEK
  encrypts the value with AES-256-GCM; the DEK itself is then encrypted
  ("wrapped") with the master key-encryption key (KEK) that lives in a file
  outside the database. Stealing the SQLite file alone therefore yields only
  ciphertext. Rotating the KEK only requires re-wrapping the small DEKs.

  Associated data (AAD) binds each ciphertext to its location
  ("customers:42:cnic"), so an attacker with DB write access cannot swap an
  encrypted CNIC from customer A into customer B's row - GCM decryption fails.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TOKEN_PREFIX = "sv1."           # version tag -> allows algorithm agility later
NONCE_LEN = 12                  # 96-bit GCM nonce (NIST SP 800-38D recommendation)
KEY_LEN = 32                    # 256-bit keys

# Symmetric secrets, each with a single purpose (key separation principle:
# compromise or misuse of one key never weakens another mechanism).
SYMMETRIC_KEYS = {
    "kek": "master key-encryption key (wraps per-record AES data keys)",
    "pepper": "password pepper (HMAC'd into the password before Argon2id)",
    "blind_index": "HMAC key for searchable CNIC index",
    "audit_hmac": "HMAC key for the tamper-evident audit chain",
    "session_hmac": "HMAC key for session-cookie integrity tags",
}


class DecryptionError(Exception):
    """Raised when ciphertext is corrupt, tampered with, or moved to another row."""


class KeyStore:
    """Loads (and on first run, generates) all keys from the key directory."""

    def __init__(self, key_dir: Path):
        self.key_dir = Path(key_dir)
        self._sym: dict[str, bytes] = {}
        self._signing_key: Ed25519PrivateKey | None = None
        self.public_key: Ed25519PublicKey | None = None

    # ------------------------------------------------------------- keygen
    def ensure_keys(self) -> list[str]:
        """Generate any missing key. Returns list of keys that were created."""
        created = []
        self.key_dir.mkdir(parents=True, exist_ok=True)
        for name in SYMMETRIC_KEYS:
            path = self.key_dir / f"{name}.key"
            if not path.exists():
                # secrets.token_bytes uses the OS CSPRNG (CryptGenRandom / getrandom)
                path.write_bytes(secrets.token_bytes(KEY_LEN))
                created.append(name)
        priv = self.key_dir / "signing_ed25519.pem"
        pub = self.key_dir / "signing_ed25519.pub.pem"
        if not priv.exists():
            sk = Ed25519PrivateKey.generate()
            priv.write_bytes(
                sk.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),  # protected by NTFS ACL (Harden-Server.ps1)
                )
            )
            pub.write_bytes(
                sk.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            created.append("signing_ed25519")
        return created

    def load(self) -> "KeyStore":
        self.ensure_keys()
        for name in SYMMETRIC_KEYS:
            data = (self.key_dir / f"{name}.key").read_bytes()
            if len(data) != KEY_LEN:
                raise ValueError(f"Key file {name}.key is corrupt (wrong length)")
            self._sym[name] = data
        self._signing_key = serialization.load_pem_private_key(
            (self.key_dir / "signing_ed25519.pem").read_bytes(), password=None
        )
        self.public_key = self._signing_key.public_key()
        return self

    def key(self, name: str) -> bytes:
        return self._sym[name]

    # ------------------------------------------------- AES-256-GCM envelope
    def encrypt_field(self, plaintext: str | None, aad: str) -> str | None:
        """Encrypt a string. `aad` binds the ciphertext to table:row:column."""
        if plaintext is None:
            return None
        aad_b = aad.encode()
        dek = AESGCM.generate_key(bit_length=256)              # fresh data key
        n1, n2 = os.urandom(NONCE_LEN), os.urandom(NONCE_LEN)  # never reuse a nonce
        ct = AESGCM(dek).encrypt(n1, plaintext.encode("utf-8"), aad_b)
        wrapped = AESGCM(self._sym["kek"]).encrypt(n2, dek, b"dek|" + aad_b)
        blob = n2 + wrapped + n1 + ct   # 12 + 48 + 12 + len(pt)+16
        return TOKEN_PREFIX + base64.urlsafe_b64encode(blob).decode()

    def decrypt_field(self, token: str | None, aad: str) -> str | None:
        if token is None:
            return None
        if not token.startswith(TOKEN_PREFIX):
            raise DecryptionError("Unknown ciphertext format")
        try:
            blob = base64.urlsafe_b64decode(token[len(TOKEN_PREFIX):])
            n2, wrapped = blob[:12], blob[12:60]
            n1, ct = blob[60:72], blob[72:]
            aad_b = aad.encode()
            dek = AESGCM(self._sym["kek"]).decrypt(n2, wrapped, b"dek|" + aad_b)
            return AESGCM(dek).decrypt(n1, ct, aad_b).decode("utf-8")
        except (InvalidTag, ValueError) as exc:
            # GCM's 128-bit auth tag failed: data altered, wrong key, or wrong row.
            raise DecryptionError("Ciphertext failed authentication") from exc

    # -------------------------------------------------------- blind index
    def blind_index(self, value: str) -> str:
        """Deterministic keyed hash so we can look up / de-duplicate a CNIC
        without storing it in plaintext or decrypting every row. Plain SHA-256
        would be brute-forceable (CNIC space is only ~10^13); the HMAC key
        prevents that unless the key file is also stolen."""
        norm = value.replace("-", "").strip()
        return hmac.new(self._sym["blind_index"], norm.encode(), hashlib.sha256).hexdigest()

    # -------------------------------------------------------- HMAC helpers
    def mac(self, key_name: str, data: bytes) -> str:
        return hmac.new(self._sym[key_name], data, hashlib.sha256).hexdigest()

    def mac_ok(self, key_name: str, data: bytes, tag: str) -> bool:
        # constant-time comparison -> no timing side channel on tag checks
        return hmac.compare_digest(self.mac(key_name, data), tag)

    # ---------------------------------------------------- Ed25519 signing
    @staticmethod
    def canonical(payload: dict) -> bytes:
        """Stable byte encoding so signer and verifier hash identical bytes."""
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

    def sign(self, payload: dict) -> str:
        return base64.b64encode(self._signing_key.sign(self.canonical(payload))).decode()

    def verify(self, payload: dict, signature_b64: str) -> bool:
        return verify_with_public_key(self.public_key, payload, signature_b64)

    def public_key_pem(self) -> str:
        return (self.key_dir / "signing_ed25519.pub.pem").read_text()


def verify_with_public_key(public_key: Ed25519PublicKey, payload: dict, signature_b64: str) -> bool:
    """Standalone verifier - needs only the PUBLIC key (used by auditors/regulators)."""
    try:
        public_key.verify(base64.b64decode(signature_b64), KeyStore.canonical(payload))
        return True
    except (InvalidSignature, ValueError):
        return False


def mask(value: str | None, visible: int = 4) -> str:
    """Data-minimisation helper: show only the last few characters."""
    if not value:
        return ""
    return "*" * max(len(value) - visible, 0) + value[-visible:]
