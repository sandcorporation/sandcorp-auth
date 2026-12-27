"""The `allows_members` column leaves the database (#238, spec #233, deploy D). The model lost
the field in 0026 (deploy C), so the release running beside this one does not read it. Going back
makes the column again as 0024 left it (NOT NULL, database default off); the dropped values do
not come back.
"""

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("oauth", "0028_client_active_admin_has_site"),
    ]

    operations = [
        migrations.RunSQL(
            sql="ALTER TABLE `oauth_client` DROP COLUMN `allows_members`",
            reverse_sql=(
                "ALTER TABLE `oauth_client` ADD COLUMN `allows_members` bool DEFAULT b'0' NOT NULL"
            ),
        ),
    ]
