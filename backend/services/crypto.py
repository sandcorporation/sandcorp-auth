"""Secrets at rest (#171, #186).

A stored secret (a signing private key, a TOTP secret, a webhook secret) lives in one column, an
sandcorp-kit `EncryptedField` (AES-256-GCM, key bundle `KIT_ENCRYPTION_KEYS`). The column is a
`SealedField`: loading a row does not open it, so a wrong key bundle stops only what needs the
secret itself. `sealed_text` is what is assigned to it (the field seals on save); `open_sealed`
is how it is read.
"""

import base64

from django.db.models import Model

from core.sealed_field import reveal


def pack(raw: bytes) -> str:
    """The text an `EncryptedField` stores a binary secret as (it holds text)."""
    return base64.urlsafe_b64encode(raw).decode()


def unpack(text: str) -> bytes:
    return base64.urlsafe_b64decode(text)


def open_sealed(instance: Model, column: str) -> bytes:
    """The secret in the sealed `column` of `instance`. Raises `ValueError` when there is none and
    the kit's `DecryptionFailed` when the key that sealed it is not in `KIT_ENCRYPTION_KEYS`."""
    text = reveal(instance, column)
    if text is None:
        raise ValueError("secret column is empty")
    return unpack(text)
