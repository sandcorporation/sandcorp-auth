"""Where a client's end-session request may send the browser back (#225). Add-only: the column has
a database default so the previous release's containers, still running during a deploy, keep
inserting clients without it."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("oauth", "0021_rs256_signing_keys")]

    operations = [
        migrations.AddField(
            model_name="client",
            name="post_logout_redirect_uris",
            field=models.JSONField(
                blank=True,
                db_default=[],
                default=list,
                verbose_name="로그아웃 후 돌아갈 URI",
            ),
        ),
    ]
