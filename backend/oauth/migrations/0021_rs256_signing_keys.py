"""Signing keys get an algorithm and resources a machine token algorithm (#223).

Existing keys are EdDSA and existing resources sign machine tokens with EdDSA, so the release
alone changes no token. The columns have a database default too, so the release before this one
can still insert rows during a roll-over. The "one active key" constraint becomes "one active key
per algorithm": its marker column is dropped and added again (MySQL cannot alter a generated
column's expression), which recomputes it for every row. Only `oauth_signingkey` and
`oauth_resource` are touched.

Going back removes the RS256 keys first (the old code reads no RSA key and its constraint
allows one active key); the EdDSA keys fit the old `public_key` width.
"""

from django.apps.registry import Apps
from django.db import migrations, models
from django.db.backends.base.schema import BaseDatabaseSchemaEditor


def drop_rs256_keys(apps: Apps, schema_editor: BaseDatabaseSchemaEditor) -> None:
    apps.get_model("oauth", "SigningKey").objects.filter(algorithm="RS256").delete()


class Migration(migrations.Migration):
    dependencies = [("oauth", "0020_passkey_step_up")]

    operations = [
        migrations.AddField(
            model_name="resource",
            name="machine_token_alg",
            field=models.CharField(
                choices=[("EdDSA", "EdDSA"), ("RS256", "RS256")],
                default="EdDSA",
                db_default="EdDSA",
                max_length=16,
                verbose_name="기계 토큰 서명 알고리즘",
            ),
        ),
        migrations.AddField(
            model_name="signingkey",
            name="algorithm",
            field=models.CharField(
                choices=[("EdDSA", "EdDSA"), ("RS256", "RS256")],
                default="EdDSA",
                db_default="EdDSA",
                max_length=16,
            ),
        ),
        migrations.AlterField(
            model_name="signingkey",
            name="public_key",
            field=models.CharField(max_length=1024),
        ),
        migrations.RemoveConstraint(
            model_name="signingkey",
            name="oauth_signingkey_single_active",
        ),
        migrations.RemoveField(model_name="signingkey", name="active_marker"),
        migrations.AddField(
            model_name="signingkey",
            name="active_marker",
            field=models.GeneratedField(
                db_persist=True,
                expression=models.Case(
                    models.When(
                        models.Q(("active", True), ("algorithm", "EdDSA")), then=models.Value(1)
                    ),
                    models.When(
                        models.Q(("active", True), ("algorithm", "RS256")), then=models.Value(2)
                    ),
                    default=models.Value(None),
                ),
                output_field=models.SmallIntegerField(null=True),
            ),
        ),
        migrations.AddConstraint(
            model_name="signingkey",
            constraint=models.UniqueConstraint(
                fields=("active_marker",), name="oauth_signingkey_single_active"
            ),
        ),
        migrations.RunPython(migrations.RunPython.noop, drop_rs256_keys),
    ]
