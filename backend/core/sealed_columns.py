"""The stored secrets under sandcorp-kit's `EncryptedField`: survey and key rotation (#171, #186).

Three columns hold a secret, sealed with the kit's key bundle (`KIT_ENCRYPTION_KEYS`): a signing
private key, a TOTP secret, a webhook secret. `survey` only reads — per column how many rows hold a
secret, how many have none where one is needed (`empty`), cannot be opened (`unopenable` — the key
that sealed it left the bundle) or were sealed with an older key than the write key (`stale_key`).
`reseal` seals the rows with an older key again with the write key (key rotation). A row that
cannot be opened has no other copy to be sealed from, so it is only counted. A retired signing
key that cannot be opened is counted apart (`retired_unopenable`) and is not a failure: nothing
reads its private half. Only counts and class
names are ever printed — no value, no key, no exception text.
"""

from dataclasses import dataclass

from django.db import connection
from django.db.models import Model, Q
from sandcorp_kit.core import crypto as kit_crypto

from core.sealed_field import SealedField


@dataclass(frozen=True)
class Column:
    label: str  # "oauth.SigningKey.private_key_sealed"
    model: type[Model]
    name: str  # the sealed column
    needed: Q  # the rows that must hold a secret
    # Rows whose secret nothing reads any more (a retired signing key: the JWKS carries its public
    # half). When one cannot be opened it is counted apart and is not a failure.
    unread: Q | None = None


@dataclass
class Tally:
    rows: int = 0  # rows holding a sealed value
    empty: int = 0  # rows that need a secret and have none
    unopenable: int = 0  # the key is not in the bundle, or the value is damaged
    stale_key: int = 0  # sealed with a key other than the write key (correct, but not current)
    retired_unopenable: int = 0  # of the unread rows, those that cannot be opened (no failure)
    resealed: int = 0  # of those, rows sealed again now

    def line(self, label: str) -> str:
        return (
            f"{label}: rows={self.rows} empty={self.empty} unopenable={self.unopenable} "
            f"stale_key={self.stale_key} retired_unopenable={self.retired_unopenable}"
        )

    @property
    def broken(self) -> int:
        return self.empty + self.unopenable


def kit_keys_error() -> str | None:
    """None when the kit can seal with the configured keys, else the class name of why not."""
    try:
        kit_crypto.seal("probe", "sealed-columns.probe")
    except Exception as error:  # the kit raises KitConfigError, FeatureUnavailable…
        return type(error).__name__
    return None


def columns() -> list[Column]:
    from accounts.models import TotpDevice
    from oauth.models import Client, SigningKey

    return [
        Column(
            "oauth.SigningKey.private_key_sealed",
            SigningKey,
            "private_key_sealed",
            Q(),
            unread=Q(active=False),
        ),
        Column("accounts.TotpDevice.secret_sealed", TotpDevice, "secret_sealed", Q()),
        Column(
            "oauth.Client.webhook_secret_sealed",
            Client,
            "webhook_secret_sealed",
            ~Q(webhook_url=""),
        ),
    ]


def _field(column: Column) -> SealedField:
    field = column.model._meta.get_field(column.name)
    assert isinstance(field, SealedField)
    return field


def reveal_text(column: Column, stored: str) -> str:
    return kit_crypto.unseal(stored, _field(column).aad())


def _replace(column: Column, pk: int, stored: str, plain: str) -> int:
    """Seal `plain` with the write key into the row, only while it still holds `stored` (a
    lookup on a sealed column is not allowed in the ORM, so this is one SQL statement)."""
    table = connection.ops.quote_name(column.model._meta.db_table)
    name = connection.ops.quote_name(column.name)
    pk_field = column.model._meta.pk
    assert pk_field is not None and pk_field.column is not None
    pk_name = connection.ops.quote_name(pk_field.column)
    sealed = kit_crypto.seal(plain, _field(column).aad())
    with connection.cursor() as cursor:
        cursor.execute(
            f"UPDATE {table} SET {name} = %s WHERE {pk_name} = %s AND {name} = %s",  # noqa: S608
            [sealed, pk, stored],
        )
        return int(cursor.rowcount)


def _walk(column: Column, *, repair: bool) -> Tally:
    current = kit_crypto.keys().current
    tally = Tally()
    model = column.model
    tally.empty = (
        model._default_manager.filter(column.needed)
        .filter(**{f"{column.name}__isnull": True})
        .count()
    )
    unread = (
        set(model._default_manager.filter(column.unread).values_list("pk", flat=True))
        if column.unread is not None
        else set()
    )
    stored_rows = model._default_manager.filter(**{f"{column.name}__isnull": False}).order_by("pk")
    for pk, stored in stored_rows.values_list("pk", column.name):
        tally.rows += 1
        text = str(stored)
        try:
            plain = reveal_text(column, text)
        except Exception:  # the key is not in the bundle, or the value is damaged
            if pk in unread:
                tally.retired_unopenable += 1
            else:
                tally.unopenable += 1
            continue
        if kit_crypto.key_id_of(text) == current:
            continue
        tally.stale_key += 1
        if repair:
            tally.resealed += _replace(column, pk, text, plain)
    return tally


def survey(column: Column) -> Tally:
    """Read-only."""
    return _walk(column, repair=False)


def reseal(column: Column) -> Tally:
    """Seal the rows with an older key again with the write key. A row that changed while this
    ran is left for the next run."""
    return _walk(column, repair=True)


def kid_counts(column: Column) -> dict[str, int]:
    """How many rows of `column` are sealed with which kit key id (read as stored, no unseal)."""
    counts: dict[str, int] = {}
    stored = column.model._default_manager.filter(**{f"{column.name}__isnull": False})
    for value in stored.values_list(column.name, flat=True):
        kid = kit_crypto.key_id_of(str(value)) or "(not sealed)"
        counts[kid] = counts.get(kid, 0) + 1
    return counts
