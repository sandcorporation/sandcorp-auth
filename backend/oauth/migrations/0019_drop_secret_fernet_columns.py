"""Drop the Fernet columns of the signing private key and the webhook secret; make the signing
key's sealed column NOT NULL (#186).

The columns left the models in 0018 and the release that did so is in production. Their values
are dropped even where they are not empty: the sealed columns hold the secrets. A signing key with
no sealed value, or a client with a webhook URL and no sealed secret, stops the migration first,
before anything is changed. The webhook's sealed column stays nullable (a client without a webhook
has no secret). Each column is dropped only if it is still there, so a run that died between two
of the statements can be run again. There is no way back except restoring a dump (reversing it
adds empty nullable columns)."""

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor
from sandcorp_kit.core import encfields

from core.secret_backfill import add_column, drop_column, require_sealed, require_sealed_webhooks


def check(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    require_sealed(apps, "oauth", "SigningKey", "private_key_sealed")
    require_sealed_webhooks(apps)


class Migration(migrations.Migration):
    dependencies = [("oauth", "0018_secret_fernet_columns_unmodeled")]

    operations = [
        migrations.RunPython(check, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="signingkey",
            name="private_key_sealed",
            field=encfields.EncryptedField(editable=False),
        ),
        migrations.RunPython(
            drop_column("oauth_signingkey", "private_key_encrypted"),
            add_column("oauth_signingkey", "private_key_encrypted"),
            atomic=False,  # DDL: MySQL cannot roll it back, and refuses it inside a transaction
        ),
        migrations.RunPython(
            drop_column("oauth_client", "webhook_secret_encrypted"),
            add_column("oauth_client", "webhook_secret_encrypted"),
            atomic=False,  # DDL: MySQL cannot roll it back, and refuses it inside a transaction
        ),
    ]
