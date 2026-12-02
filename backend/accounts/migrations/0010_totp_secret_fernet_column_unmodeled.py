"""The Fernet column of the TOTP secret leaves the model (#186).

The sealed column is the only one the app reads and writes now. The database column stays —
nullable, so a release still running during the roll-over (it writes the Fernet column) and this
one (it does not) can both insert — and is dropped by the migration after this release is in
production."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("accounts", "0009_seal_totp_secret")]

    operations = [
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.RemoveField(model_name="totpdevice", name="secret_encrypted")
            ],
            database_operations=[
                migrations.AlterField(
                    model_name="totpdevice",
                    name="secret_encrypted",
                    field=models.BinaryField(null=True, blank=True),
                )
            ],
        )
    ]
