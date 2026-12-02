"""Seal every signing private key and webhook secret with sandcorp-kit's `EncryptedField`
(#171). Reads the Fernet columns, writes the new ones; the Fernet columns and the public
`kid`/key columns are untouched, so the JWKS does not change. Already sealed rows are skipped.
Prints `filled/skipped/failed` per column and stops when a value cannot be read."""

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor

from core.secret_backfill import Column, migrate


def seal(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    migrate(
        [
            Column(
                "oauth.SigningKey.private_key_encrypted",
                apps.get_model("oauth", "SigningKey"),
                "private_key_encrypted",
                "private_key_sealed",
            ),
            Column(
                "oauth.Client.webhook_secret_encrypted",
                apps.get_model("oauth", "Client"),
                "webhook_secret_encrypted",
                "webhook_secret_sealed",
            ),
        ]
    )


class Migration(migrations.Migration):
    dependencies = [("oauth", "0016_sealed_secret_columns")]

    # No reverse: the Fernet columns still hold every secret, the sealed ones are just ignored.
    operations = [migrations.RunPython(seal, migrations.RunPython.noop)]
