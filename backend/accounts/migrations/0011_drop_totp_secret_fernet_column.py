"""Drop the Fernet column of the TOTP secret and make the sealed one NOT NULL (#186).

The column left the model in 0010 and the release that did so is in production. Its value is
dropped even where it is not empty: the sealed column holds the secret. A row with no sealed value
stops the migration first, before anything is changed. The column is dropped only if it is still
there, so a run that died half way can be run again. There is no way back except restoring a dump
(reversing it adds an empty nullable column)."""

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor
from sandcorp_kit.core import encfields

from core.secret_backfill import add_column, drop_column, require_sealed


def check(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    require_sealed(apps, "accounts", "TotpDevice", "secret_sealed")


class Migration(migrations.Migration):
    dependencies = [("accounts", "0010_totp_secret_fernet_column_unmodeled")]

    operations = [
        migrations.RunPython(check, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="totpdevice",
            name="secret_sealed",
            field=encfields.EncryptedField(editable=False),
        ),
        migrations.RunPython(
            drop_column("accounts_totpdevice", "secret_encrypted"),
            add_column("accounts_totpdevice", "secret_encrypted"),
            atomic=False,  # DDL: MySQL cannot roll it back, and refuses it inside a transaction
        ),
    ]
