"""Keep the sealed column of every stored secret equal to its Fernet column (#171).

While both columns exist the Fernet one is the truth (`services.crypto.open_secret`). The data
migrations (historical models) fill the sealed column of rows that have none; `manage.py secrets`
(real models) also finds and repairs rows where the two disagree — a release that does not know
the sealed column changed only the Fernet one — and rows sealed with a key other than the write
key. Everything is derived from the Fernet value and written only if the Fernet value is still
the one that was read, so a second run finds nothing to do and a rotation in between is never
overwritten. Only counts and class names are ever printed or raised — no value, no key, no
exception text (those can quote a token).
"""

from collections.abc import Iterable
from dataclasses import dataclass, replace

from django.db.models import Model
from sandcorp_kit.core import crypto as kit_crypto

from core.sealed_field import SealedField
from services.crypto import decrypt_secret, pack


@dataclass(frozen=True)
class Column:
    label: str  # "oauth.SigningKey.private_key_encrypted"
    model: type[Model]
    legacy: str  # the Fernet column
    sealed: str  # the sealed column


@dataclass
class Tally:
    filled: int = 0  # sealed now (a dry run: would be)
    skipped: int = 0  # nothing to fill: already sealed, or no secret
    failed: int = 0  # the Fernet value could not be read
    mismatch: int = 0  # sealed value opens to something other than the Fernet value
    unopenable: int = 0  # sealed value does not open (its key is not in the bundle, or damaged)
    stale_key: int = 0  # sealed with a key other than the write key (correct, but not current)
    resealed: int = 0  # of those, rows sealed again now

    def line(self, label: str, fill_word: str = "filled") -> str:
        return f"{label}: {fill_word}={self.filled} skipped={self.skipped} failed={self.failed}"

    def check_line(self, resealed_word: str = "mismatch") -> str:
        return (
            f"  {resealed_word}={self.mismatch} unopenable={self.unopenable} "
            f"stale_key={self.stale_key}"
        )

    @property
    def needs_reseal(self) -> int:
        return self.mismatch + self.unopenable


class KitKeysUnusable(RuntimeError):
    """The kit's key bundle (`KIT_ENCRYPTION_KEYS`, `KIT_BLIND_INDEX_KEY`) cannot seal."""


def kit_keys_error() -> str | None:
    """None when the kit can seal with the configured keys, else the class name of why not."""
    try:
        kit_crypto.seal("probe", "secret-backfill.probe")
    except Exception as error:  # the kit raises KitConfigError, FeatureUnavailable…
        return type(error).__name__
    return None


def _need_keys(column: Column) -> None:
    if (why := kit_keys_error()) is not None:
        raise KitKeysUnusable(
            f"{column.label}: the sandcorp-kit key bundle cannot seal ({why}); "
            "set KIT_ENCRYPTION_KEYS and KIT_BLIND_INDEX_KEY"
        )


def fill(column: Column, *, dry_run: bool = False) -> Tally:
    """Seal the rows of `column` that have no sealed value yet. With `dry_run`, count only."""
    model = column.model
    pending = list(
        model._default_manager.filter(
            **{f"{column.legacy}__isnull": False, f"{column.sealed}__isnull": True}
        ).values_list("pk", column.legacy)
    )
    tally = Tally(skipped=model._default_manager.count() - len(pending))
    if pending:
        _need_keys(column)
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
            pk=pk, **{column.legacy: token, f"{column.sealed}__isnull": True}
        ).update(**{column.sealed: pack(plain)})
    return tally


def fill_all(columns: Iterable[Column], *, dry_run: bool = False) -> list[tuple[Column, Tally]]:
    return [(column, fill(column, dry_run=dry_run)) for column in columns]


def _check(column: Column, *, repair: bool) -> Tally:
    """Compare every row that has both columns: sealed value opens to the Fernet value, sealed
    with the write key. With `repair`, seal the rows that do not again from the Fernet value —
    only while that Fernet value is still the stored one."""
    model = column.model
    field = model._meta.get_field(column.sealed)
    assert isinstance(field, SealedField)
    current = kit_crypto.keys().current
    tally = Tally()
    rows = model._default_manager.filter(
        **{f"{column.legacy}__isnull": False, f"{column.sealed}__isnull": False}
    ).order_by("pk")
    for pk, token, stored in rows.values_list("pk", column.legacy, column.sealed):
        try:
            plain = pack(decrypt_secret(bytes(token)))
        except Exception:
            tally.failed += 1
            continue
        try:
            opened = kit_crypto.unseal(str(stored), field.aad())
        except Exception:  # the key is not in the bundle, or the value is damaged
            tally.unopenable += 1
        else:
            if opened != plain:
                tally.mismatch += 1
            elif kit_crypto.key_id_of(str(stored)) != current:
                tally.stale_key += 1  # correct, but still to be sealed with the write key
            else:
                tally.skipped += 1
                continue
        if repair:
            tally.resealed += model._default_manager.filter(pk=pk, **{column.legacy: token}).update(
                **{column.sealed: plain}
            )
    return tally


def survey(column: Column) -> Tally:
    """Read-only: what `fill` would seal and what `reseal` would repair."""
    return _merge(fill(column, dry_run=True), _check(column, repair=False))


def reseal(column: Column) -> Tally:
    """Fill the rows without a sealed value, then seal again the rows that disagree with their
    Fernet value, cannot be opened, or were sealed with an older key."""
    return _merge(fill(column), _check(column, repair=True))


def _merge(filled: Tally, checked: Tally) -> Tally:
    return replace(
        filled,
        failed=filled.failed + checked.failed,
        mismatch=checked.mismatch,
        unopenable=checked.unopenable,
        stale_key=checked.stale_key,
        resealed=checked.resealed,
    )


class BackfillFailed(RuntimeError):
    """Some Fernet values could not be read (the message carries only the counts)."""


def migrate(columns: Iterable[Column]) -> None:
    """What a data migration does: fill, print one line per column, stop when a value could not
    be read. A second run finds the rest, so a stop can be fixed and the migration run again."""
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
            "accounts.TotpDevice.secret_encrypted",
            TotpDevice,
            "secret_encrypted",
            "secret_sealed",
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
    counts: dict[str, int] = {}
    stored = column.model._default_manager.filter(**{f"{column.sealed}__isnull": False})
    for value in stored.values_list(column.sealed, flat=True):
        kid = kit_crypto.key_id_of(str(value)) or "(not sealed)"
        counts[kid] = counts.get(kid, 0) + 1
    return counts
