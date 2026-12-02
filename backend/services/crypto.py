"""Secrets at rest (#171).

A stored secret (a signing private key, a TOTP secret, a webhook secret) lives in two columns
while the move from Fernet to sandcorp-kit's `EncryptedField` is under way:

- the old one, a Fernet token under `settings.SIGNING_KEY_ENCRYPTION_KEY` (what a previous
  release reads);
- the new one, an `EncryptedField` (AES-256-GCM, key bundle `KIT_ENCRYPTION_KEYS`).

A write fills both (`seal`) so a previous release, still running while a deploy rolls over, can
read what the new one wrote. A read takes the old column (`open_secret`), the one every release
writes, and `manage.py secrets` checks that the new one agrees. Reading the new column instead, then
dropping the old column and `SIGNING_KEY_ENCRYPTION_KEY`, is a later step.
"""

import base64
from dataclasses import dataclass

from cryptography.fernet import Fernet
from django.conf import settings


def _fernet() -> Fernet:
    return Fernet(settings.SIGNING_KEY_ENCRYPTION_KEY)


def encrypt_secret(raw: bytes) -> bytes:
    """The old column's value: a Fernet token."""
    return _fernet().encrypt(raw)


def decrypt_secret(token: bytes) -> bytes:
    return _fernet().decrypt(token)


def pack(raw: bytes) -> str:
    """The text an `EncryptedField` stores a binary secret as (it holds text)."""
    return base64.urlsafe_b64encode(raw).decode()


def unpack(text: str) -> bytes:
    return base64.urlsafe_b64decode(text)


@dataclass(frozen=True)
class Sealed:
    """One secret as both columns hold it."""

    legacy: bytes  # Fernet token
    sealed: str  # plaintext for the `EncryptedField` (it seals on save)


def seal(raw: bytes) -> Sealed:
    return Sealed(legacy=encrypt_secret(raw), sealed=pack(raw))


def open_secret(legacy: bytes | memoryview | None) -> bytes:
    """The secret. While both columns exist the Fernet one is the truth: every release writes it,
    and a release that does not know the sealed column (a roll-over, a rollback) changes it alone,
    so a sealed copy can lag behind. The sealed column is written and checked (`manage.py secrets`),
    not read, until the Fernet one is dropped."""
    if legacy is None:
        raise ValueError("secret column is empty")
    return decrypt_secret(bytes(legacy))
