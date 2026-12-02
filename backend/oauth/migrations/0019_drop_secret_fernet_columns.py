"""Drop the Fernet columns of the signing private key and the webhook secret; make the signing
key's sealed column NOT NULL (#186).

The columns left the models in 0018 and the release that did so is in production. Their values
are dropped even where they are not empty: the sealed columns hold the secrets. A signing key with
no sealed value stops the migration first, before anything is changed. The webhook's sealed column
stays nullable (a client without a webhook has no secret). There is no way back except restoring a
dump (reversing it adds empty nullable columns)."""

from django.apps.registry import Apps
from django.db import migrations
from django.db.backends.base.schema import BaseDatabaseSchemaEditor
from sandcorp_kit.core import encfields

from core.secret_backfill import require_sealed


def check(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    require_sealed(apps, "oauth", "SigningKey", "private_key_sealed")
    # A webhook that is set needs its secret.
    clients = apps.get_model("oauth", "Client")._default_manager
    hooked = clients.exclude(webhook_url="").filter(webhook_secret_sealed__isnull=True).count()
    if hooked:
        raise RuntimeError(
            f"oauth.Client: {hooked} client(s) have a webhook URL and no sealed webhook secret — "
            "their secret is only in the Fernet column. Seal them first, then migrate."
        )


class Migration(migrations.Migration):
    dependencies = [("oauth", "0018_secret_fernet_columns_unmodeled")]

    operations = [
        migrations.RunPython(check, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="signingkey",
            name="private_key_sealed",
            field=encfields.EncryptedField(editable=False),
        ),
        migrations.RunSQL(
            sql="ALTER TABLE oauth_signingkey DROP COLUMN private_key_encrypted",
            reverse_sql=(
                "ALTER TABLE oauth_signingkey ADD COLUMN private_key_encrypted longblob NULL"
            ),
        ),
        migrations.RunSQL(
            sql="ALTER TABLE oauth_client DROP COLUMN webhook_secret_encrypted",
            reverse_sql=(
                "ALTER TABLE oauth_client ADD COLUMN webhook_secret_encrypted longblob NULL"
            ),
        ),
    ]
