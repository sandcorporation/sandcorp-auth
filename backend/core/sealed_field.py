"""A sealed column that is not opened when its row is loaded (#171).

sandcorp-kit's `EncryptedField` unseals on every load, so one wrong key in `KIT_ENCRYPTION_KEYS`
would stop every query that touches the row — the JWKS, every client lookup, a login screen —
though only signing, a TOTP check or a webhook signature needs the secret itself. `SealedField`
loads it as it is stored (`Stored`, still `enc1:…`), saves a loaded value back unchanged, and
seals a plain `str` assigned to it with the kit's write key as before. Opening is
explicit: `reveal`.

It deconstructs as the kit's `EncryptedField`, so migrations (and their historical models) use the
kit's field and need no change.
"""

from collections.abc import Sequence

from django.db import models
from sandcorp_kit.core import crypto
from sandcorp_kit.core.encfields import EncryptedField


class Stored(str):
    """The column's text exactly as the database holds it (sealed, not opened)."""


class SealedField(EncryptedField):
    def deconstruct(self) -> tuple[str, str, Sequence[object], dict[str, object]]:
        name, _, args, kwargs = super().deconstruct()
        return name, "sandcorp_kit.core.encfields.EncryptedField", args, kwargs

    def from_db_value(
        self, value: str | None, expression: object, connection: object
    ) -> str | None:
        return None if value is None else Stored(value)

    def get_prep_value(self, value: object) -> str | None:
        if isinstance(value, Stored):
            return str(value)  # loaded as stored: saving it again must not seal it twice
        return super().get_prep_value(value)

    def value_to_string(self, obj: models.Model) -> str:
        value = self.value_from_object(obj)
        return str(value) if isinstance(value, Stored) else super().value_to_string(obj)


def reveal(instance: models.Model, name: str) -> str | None:
    """Open the sealed column `name` of `instance` (None when it is null). Raises the kit's
    `DecryptionFailed` when the key is not in `KIT_ENCRYPTION_KEYS`."""
    value = getattr(instance, name)
    if value is None:
        return None
    field = instance._meta.get_field(name)
    assert isinstance(field, SealedField)
    return crypto.unseal(value, field.aad()) if crypto.is_sealed(value) else str(value)
