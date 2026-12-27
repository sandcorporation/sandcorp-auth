"""「사이트 리소스」 (#235, spec #233, deploy A). Add-only: the previous release's containers run
beside this one during a deploy and insert clients without `site_resource` (nullable), and the
release that later drops `allows_members` from the model inserts without it (database default)."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("oauth", "0023_resource_member_access"),
    ]

    operations = [
        migrations.AddField(
            model_name="client",
            name="site_resource",
            field=models.ForeignKey(
                blank=True,
                help_text=(
                    "일반 사용자를 받는 사이트의 로그인 클라이언트만 그 사이트의 리소스에 "
                    "잇는다. 대표만 쓰는 클라이언트는 잇지 않고 비워 둔다. 이어 두면 그 "
                    "리소스의 「일반 사용자 허용」을 올릴 때(AI 앱과 함께 쓰는 리소스 "
                    "등) 이 클라이언트도 함께 열린다. 아직 로그인 판정에는 쓰지 않는다."
                ),
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="site_clients",
                to="oauth.resource",
                verbose_name="사이트 리소스",
            ),
        ),
        migrations.AlterField(
            model_name="client",
            name="allows_members",
            field=models.BooleanField(
                db_default=False,
                default=False,
                help_text=(
                    "켜면 대표 말고 일반 사용자(소셜 로그인 계정)도 이 클라이언트로 "
                    "로그인한다. 일반 사용자는 "
                    "login·openid·profile·email 스코프만 받는다."
                ),
                verbose_name="일반 사용자 허용",
            ),
        ),
        migrations.AddConstraint(
            model_name="client",
            constraint=models.CheckConstraint(
                condition=models.Q(
                    ("site_resource__isnull", True),
                    models.Q(("kind__in", ["confidential", "public"]), ("registered_via", "admin")),
                    _connector="OR",
                ),
                name="oauth_client_site_resource_admin_only",
            ),
        ),
    ]
