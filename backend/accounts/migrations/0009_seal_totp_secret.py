"""Seal every stored TOTP secret with sandcorp-kit's `EncryptedField` (#171).

Reads the Fernet column, writes the new one; the Fernet column is left as it is. A row that is
already sealed is skipped, so a second run does nothing. Prints `filled/skipped/failed` per
column and stops when a value cannot be read."""

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor

from core.secret_backfill import Column, migrate


def seal(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    migrate(
        [
            Column(
                "accounts.TotpDevice.secret_encrypted",
                apps.get_model("accounts", "TotpDevice"),
                "secret_encrypted",
                "secret_sealed",
            )
        ]
    )


class Migration(migrations.Migration):
    dependencies = [("accounts", "0008_sealed_secret_columns")]

    # No reverse: the Fernet column still holds every secret, the sealed one is just ignored.
    operations = [migrations.RunPython(seal, migrations.RunPython.noop)]
