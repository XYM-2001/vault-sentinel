"""Cryptographic primitives for Vault Sentinel.

Uses Argon2id for key derivation, AES-256-GCM for authenticated encryption,
CSPRNG password generation, and HMAC-SHA256 for blind reuse fingerprinting.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import os
import secrets
from dataclasses import asdict, dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


class VaultAuthError(Exception):
    """Raised when vault authentication, key derivation, or decryption fails."""


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters (`memory_cost` in KiB)."""

    memory_cost: int = 65536  # 64 MiB
    iterations: int = 3
    lanes: int = 4
    length: int = 32

    def to_dict(self) -> dict[str, int]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KdfParams":
        return cls(
            memory_cost=int(data["memory_cost"]),
            iterations=int(data["iterations"]),
            lanes=int(data["lanes"]),
            length=int(data["length"]),
        )


DEFAULT_KDF = KdfParams()
FAST_TEST_KDF = KdfParams(memory_cost=8192, iterations=1, lanes=1, length=32)

_LOWERCASE = "abcdefghijkmnopqrstuvwxyz"
_LOWERCASE_FULL = "abcdefghijklmnopqrstuvwxyz"
_UPPERCASE = "ABCDEFGHJKLMNPQRSTUVWXYZ"
_UPPERCASE_FULL = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_DIGITS = "23456789"
_DIGITS_FULL = "0123456789"
_SYMBOLS = "!@#$%^&*()-_=+[]{}?"


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def b64u_decode(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text.encode("ascii"))
    except Exception as exc:
        raise VaultAuthError("Malformed base64url field in vault envelope.") from exc


def derive_key(passphrase: str | bytes, salt: bytes, params: KdfParams = DEFAULT_KDF) -> bytes:
    """Derive a 256-bit encryption key using Argon2id."""
    if isinstance(passphrase, str):
        secret_bytes = passphrase.encode("utf-8")
    else:
        secret_bytes = bytes(passphrase)
    if not secret_bytes:
        raise VaultAuthError("Master passphrase must not be empty.")
    if len(salt) < 16:
        raise VaultAuthError("Salt must be at least 16 bytes.")

    kdf = Argon2id(
        salt=salt,
        length=params.length,
        iterations=params.iterations,
        lanes=params.lanes,
        memory_cost=params.memory_cost,
    )
    return kdf.derive(secret_bytes)


def encrypt_envelope(plaintext: bytes, key: bytes, aad: bytes) -> dict[str, str]:
    """Encrypt plaintext bytes with AES-256-GCM and a fresh 96-bit nonce."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {
        "nonce": b64u_encode(nonce),
        "ciphertext": b64u_encode(ciphertext),
    }


def decrypt_envelope(envelope: dict[str, Any], key: bytes, aad: bytes) -> bytes:
    """Decrypt AES-256-GCM envelope and verify AAD + authentication tag."""
    if len(key) != 32:
        raise VaultAuthError("Invalid key length for AES-256-GCM.")
    if not isinstance(envelope, dict) or "nonce" not in envelope or "ciphertext" not in envelope:
        raise VaultAuthError("Malformed vault envelope.")
    nonce = b64u_decode(str(envelope["nonce"]))
    ciphertext = b64u_decode(str(envelope["ciphertext"]))
    if len(nonce) != 12:
        raise VaultAuthError("Invalid AES-GCM nonce length.")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VaultAuthError("Invalid master passphrase or tampered vault data.") from exc


def zero_bytearray(buf: bytearray | None) -> None:
    """Overwrite a mutable bytearray in-place with zeros."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def generate_secure_password(
    length: int = 24,
    include_symbols: bool = True,
    exclude_ambiguous: bool = True,
    allowed_symbols: str | None = None,
) -> str:
    """Generate a CSPRNG password guaranteeing character-class diversity."""
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")

    lowers = _LOWERCASE if exclude_ambiguous else _LOWERCASE_FULL
    uppers = _UPPERCASE if exclude_ambiguous else _UPPERCASE_FULL
    digits = _DIGITS if exclude_ambiguous else _DIGITS_FULL

    pools = [lowers, uppers, digits]
    if include_symbols:
        sym_pool = _SYMBOLS
        if allowed_symbols is not None:
            cleaned_syms = "".join(
                dict.fromkeys(ch for ch in allowed_symbols if not ch.isalnum() and not ch.isspace())
            )
            if cleaned_syms:
                sym_pool = cleaned_syms
        pools.append(sym_pool)

    chars = [secrets.choice(pool) for pool in pools]
    combined = "".join(pools)
    chars.extend(secrets.choice(combined) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def blind_hmac_fingerprint(secret_value: str, audit_key: bytes) -> str:
    """Compute keyed HMAC-SHA256 digest for zero-exposure reuse detection."""
    return hmac.new(audit_key, secret_value.encode("utf-8"), hashlib.sha256).hexdigest()


def estimate_entropy_bits(password: str) -> float:
    """Estimate character-pool and Shannon entropy in bits without logging input."""
    if not password:
        return 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32
    pool = max(pool, 1)

    pool_bits = len(password) * math.log2(pool)

    # Also compute empirical Shannon entropy scaled by length to catch repetitions like "aaaaAAAA1111!!!!"
    counts: dict[str, int] = {}
    for ch in password:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(password)
    shannon_per_char = -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())
    shannon_bits = shannon_per_char * n
    return min(pool_bits, shannon_bits * 1.5)
