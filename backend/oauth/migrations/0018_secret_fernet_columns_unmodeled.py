"""The Fernet columns of the signing private key and the webhook secret leave the models (#186).

The sealed columns are the only ones the app reads and writes now. The database columns stay —
nullable, so a release still running during the roll-over (it writes the Fernet columns) and this
one (it does not) can both insert — and are dropped by the migration after this release is in
production."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("oauth", "0017_seal_secrets")]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.RemoveField(model_name="signingkey", name="private_key_encrypted"),
                migrations.RemoveField(model_name="client", name="webhook_secret_encrypted"),
            ],
            database_operations=[
                migrations.AlterField(
                    model_name="signingkey",
                    name="private_key_encrypted",
                    field=models.BinaryField(null=True, blank=True),
                ),
                migrations.AlterField(
                    model_name="client",
                    name="webhook_secret_encrypted",
                    field=models.BinaryField(null=True, blank=True, editable=False),
                ),
            ],
        )
    ]
