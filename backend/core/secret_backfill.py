"""The data migrations that sealed the stored secrets (`accounts.0009`, `oauth.0017`, #171), and
the helpers of the ones that dropped the Fernet columns (`accounts.0011`, `oauth.0019`, #186).

The sealing ones read the old Fernet columns of the historical models and write the sealed ones; a
database that was never sealed is the only one that has rows to fill (a new or empty one has none,
so nothing here needs a key then). The columns left the models and the database in #186; the
sealed column is the one every other part of the app reads (`core.sealed_columns` checks it). This
module imports no app code, so later releases can change or drop that code without breaking
`migrate` on an empty database. Only counts and class names are ever printed or raised — no value,
no key, no exception text (those can quote a token).
"""

import base64
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from cryptography.fernet import Fernet
from django.apps.registry import Apps
from django.conf import settings
from django.db.backends.base.schema import BaseDatabaseSchemaEditor
from django.db.models import Model
from sandcorp_kit.core import crypto as kit_crypto


@dataclass(frozen=True)
class Column:
    label: str  # "oauth.SigningKey.private_key_encrypted"
    model: type[Model]
    legacy: str  # the Fernet column
    sealed: str  # the sealed column


@dataclass
class Tally:
    filled: int = 0  # sealed now
    skipped: int = 0  # nothing to fill: already sealed, or no secret
    failed: int = 0  # the Fernet value could not be read

    def line(self, label: str) -> str:
        return f"{label}: filled={self.filled} skipped={self.skipped} failed={self.failed}"


class KitKeysUnusable(RuntimeError):
    """The kit's key bundle (`KIT_ENCRYPTION_KEYS`, `KIT_BLIND_INDEX_KEY`) cannot seal."""


class BackfillFailed(RuntimeError):
    """Some Fernet values could not be read (the message carries only the counts)."""


def decrypt_legacy(token: bytes) -> bytes:
    return Fernet(settings.SIGNING_KEY_ENCRYPTION_KEY).decrypt(token)


def pack(raw: bytes) -> str:
    """The text the sealed column stores a binary secret as (a copy of `services.crypto.pack`, so
    the migrations do not depend on app code that later releases change)."""
    return base64.urlsafe_b64encode(raw).decode()


def kit_keys_error() -> str | None:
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


def fill(column: Column) -> Tally:
    """Seal the rows of `column` that have no sealed value yet."""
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
            plain = decrypt_legacy(bytes(token))
        except Exception:  # InvalidToken carries nothing, but stay out of the exception text
            tally.failed += 1
            continue
        tally.filled += model._default_manager.filter(
            pk=pk, **{column.legacy: token, f"{column.sealed}__isnull": True}
        ).update(**{column.sealed: pack(plain)})
    return tally


def migrate(columns: Iterable[Column]) -> None:
    """What a data migration does: fill, print one line per column, stop when a value could not
    be read. A second run finds the rest, so a stop can be fixed and the migration run again."""
    failed = 0
    for column in columns:
        tally = fill(column)
        print(f"\n  {tally.line(column.label)}", end="")
        failed += tally.failed
    if failed:
        raise BackfillFailed(
            f"{failed} stored secret(s) could not be read with SIGNING_KEY_ENCRYPTION_KEY; "
            "nothing was changed for them (see the counts above)"
        )


def require_sealed(apps: Apps, app_label: str, model: str, sealed: str) -> None:
    """For the migrations that drop the Fernet columns (#186): a row whose sealed column is empty
    has no secret the app can read, so they stop before changing anything, with the table and a
    count — never a value."""
    rows = apps.get_model(app_label, model)._default_manager.filter(**{f"{sealed}__isnull": True})
    count = rows.count()
    if count:
        raise RuntimeError(
            f"{app_label}.{model}: {count} row(s) have no sealed value ({sealed} is empty). "
            "Handle the `empty` rows of `manage.py secrets status` on the release that is "
            "running first (signing key: `signing_keys rotate`; TOTP: `owner reset-totp`), "
            "or restore the value from a dump if only the old column had it; then migrate."
        )


def require_sealed_webhooks(apps: Apps) -> None:
    """Same for a client that has a webhook URL but no sealed webhook secret."""
    clients = apps.get_model("oauth", "Client")._default_manager
    count = clients.exclude(webhook_url="").filter(webhook_secret_sealed__isnull=True).count()
    if count:
        raise RuntimeError(
            f"oauth.Client: {count} client(s) have a webhook URL and no sealed webhook secret. "
            "Run `clients webhook --client-id=<id> --rotate-secret` (or `--remove`) for them on "
            "the release that is running, then migrate."
        )


def drop_column(table: str, column: str) -> Callable[[Apps, BaseDatabaseSchemaEditor], None]:
    """A migration step that drops `column` only if it is still there. MySQL commits every DDL
    statement alone, so a migration that died after one of them is run again from the top; a
    plain `DROP COLUMN` would fail on the column that is already gone, every deploy."""

    def forwards(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
        connection = schema_editor.connection
        with connection.cursor() as cursor:
            names = [c.name for c in connection.introspection.get_table_description(cursor, table)]
        if column in names:
            schema_editor.execute(
                f"ALTER TABLE {schema_editor.quote_name(table)} "
                f"DROP COLUMN {schema_editor.quote_name(column)}"
            )

    return forwards


def add_column(table: str, column: str) -> Callable[[Apps, BaseDatabaseSchemaEditor], None]:
    """The reverse of `drop_column`: an empty, nullable column (the values are not coming back)."""

    def backwards(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
        connection = schema_editor.connection
        with connection.cursor() as cursor:
            names = [c.name for c in connection.introspection.get_table_description(cursor, table)]
        if column not in names:
            schema_editor.execute(
                f"ALTER TABLE {schema_editor.quote_name(table)} "
                f"ADD COLUMN {schema_editor.quote_name(column)} longblob NULL"
            )

    return backwards
