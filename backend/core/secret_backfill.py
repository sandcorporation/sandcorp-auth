"""Fill the `EncryptedField` column of every stored secret from its Fernet column (#171).

Shared by the data migrations (historical models) and `manage.py secrets` (real models): a
row is filled when its Fernet column has a value and its sealed column is still null, so a
second run finds nothing to do. Only counts and class names are ever printed or raised — no
value, no key, no exception text (those can quote a token).
"""

from collections.abc import Iterable
from dataclasses import dataclass

from django.db.models import F, Model, TextField
from django.db.models.functions import Cast
from sandcorp_kit.core import crypto as kit_crypto

from services.crypto import decrypt_secret, pack


@dataclass(frozen=True)
class Column:
    label: str  # "oauth.SigningKey.private_key_encrypted"
    model: type[Model]
    legacy: str  # the Fernet column
    sealed: str  # the EncryptedField column


@dataclass
class Tally:
    filled: int = 0  # sealed now (a dry run: would be)
    skipped: int = 0  # nothing to fill: already sealed, or no secret
    failed: int = 0  # the Fernet value could not be read

    def line(self, label: str, fill_word: str = "filled") -> str:
        return f"{label}: {fill_word}={self.filled} skipped={self.skipped} failed={self.failed}"


class KitKeysUnusable(RuntimeError):
    """The kit's key bundle (`KIT_ENCRYPTION_KEYS`, `KIT_BLIND_INDEX_KEY`) cannot seal."""


def kit_keys_error() -> str | None:
    """None when the kit can seal with the configured keys, else the class name of why not."""
    try:
        kit_crypto.seal("probe", "secret-backfill.probe")
    except Exception as error:  # the kit raises KitConfigError, FeatureUnavailable…
        return type(error).__name__
    return None


def fill(column: Column, *, dry_run: bool = False) -> Tally:
    """Seal the rows of `column` that are not sealed yet. With `dry_run`, count only."""
    model = column.model
    pending = list(
        model._default_manager.filter(
            **{f"{column.legacy}__isnull": False, f"{column.sealed}__isnull": True}
        ).values_list("pk", column.legacy)
    )
    tally = Tally(skipped=model._default_manager.count() - len(pending))
    if pending and (why := kit_keys_error()) is not None:
        raise KitKeysUnusable(
            f"{column.label}: the sandcorp-kit key bundle cannot seal ({why}); "
            "set KIT_ENCRYPTION_KEYS and KIT_BLIND_INDEX_KEY"
        )
    for pk, token in pending:
        try:
            plain = decrypt_secret(bytes(token))
        except Exception:  # InvalidToken carries nothing, but stay out of the exception text
            tally.failed += 1
            continue
        if dry_run:
            tally.filled += 1
            continue
        tally.filled += model._default_manager.filter(
            pk=pk, **{f"{column.sealed}__isnull": True}
        ).update(**{column.sealed: pack(plain)})
    return tally


def fill_all(columns: Iterable[Column], *, dry_run: bool = False) -> list[tuple[Column, Tally]]:
    return [(column, fill(column, dry_run=dry_run)) for column in columns]


class BackfillFailed(RuntimeError):
    """Some Fernet values could not be read (the message carries only the counts)."""


def migrate(columns: Iterable[Column]) -> None:
    """What a data migration does: fill, print one line per column, stop when a value could not
    be read. Rows filled before the stop stay filled (a second run only finds the rest)."""
    failed = 0
    for column, tally in fill_all(columns):
        print(f"\n  {tally.line(column.label)}", end="")
        failed += tally.failed
    if failed:
        raise BackfillFailed(
            f"{failed} stored secret(s) could not be read with SIGNING_KEY_ENCRYPTION_KEY; "
            "nothing was changed for them (see the counts above)"
        )


def real_columns() -> list[Column]:
    """The three stored secrets, on the real models (not the migrations' historical ones)."""
    from accounts.models import TotpDevice
    from oauth.models import Client, SigningKey

    return [
        Column(
            "oauth.SigningKey.private_key_encrypted",
            SigningKey,
            "private_key_encrypted",
            "private_key_sealed",
        ),
        Column(
            "accounts.TotpDevice.secret_encrypted", TotpDevice, "secret_encrypted", "secret_sealed"
        ),
        Column(
            "oauth.Client.webhook_secret_encrypted",
            Client,
            "webhook_secret_encrypted",
            "webhook_secret_sealed",
        ),
    ]


def kid_counts(column: Column) -> dict[str, int]:
    """How many rows of `column` are sealed with which kit key id (read as stored, no unseal)."""
    raw = Cast(F(column.sealed), output_field=TextField())
    counts: dict[str, int] = {}
    stored = column.model._default_manager.filter(**{f"{column.sealed}__isnull": False})
    for value in stored.annotate(_raw=raw).values_list("_raw", flat=True):
        kid = kit_crypto.key_id_of(str(value)) or "(not sealed)"
        counts[kid] = counts.get(kid, 0) + 1
    return counts


def reseal(column: Column) -> Tally:
    """Re-seal the rows of `column` that a key other than the write key sealed. `filled` counts
    those; a row whose key is not in the bundle counts as `failed` and is left alone."""
    current = kit_crypto.keys().current
    tally = Tally()
    raw = Cast(F(column.sealed), output_field=TextField())
    stored = column.model._default_manager.filter(**{f"{column.sealed}__isnull": False})
    for pk, value in stored.annotate(_raw=raw).order_by("pk").values_list("pk", "_raw"):
        if kit_crypto.key_id_of(str(value)) == current:
            tally.skipped += 1
            continue
        try:
            plain = kit_crypto.unseal(str(value), _aad(column))
        except Exception:
            tally.failed += 1
            continue
        tally.filled += column.model._default_manager.filter(pk=pk).update(**{column.sealed: plain})
    return tally


def _aad(column: Column) -> str:
    return f"{column.model._meta.label_lower}.{column.sealed}"
