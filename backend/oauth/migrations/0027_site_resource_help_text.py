"""The site resource's help text says it cannot be empty for a new client (#244, spec #233,
deploy C). No data and no schema change (`sqlmigrate` is a no-op)."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("oauth", "0026_remove_client_allows_members_state"),
    ]

    operations = [
        migrations.AlterField(
            model_name="client",
            name="site_resource",
            field=models.ForeignKey(
                blank=True,
                help_text=(
                    "이 클라이언트가 사람을 로그인시키는 사이트의 리소스. "
                    "대표만 쓰는 사이트의 클라이언트는 AI 앱과 함께 쓰는 리소스에 잇지 않는다. "
                    "사이트용 리소스를 따로 만들어 닫힘으로 두고 거기에 잇는다"
                    "(함께 쓰는 리소스에 이으면 그 리소스를 일반 사용자에게 열 때 "
                    "이 사이트의 로그인도 함께 열린다). "
                    "관리자가 등록한 활성 기밀·공개 클라이언트는 비울 수 없다."
                ),
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="site_clients",
                to="oauth.resource",
                verbose_name="사이트 리소스",
            ),
        ),
    ]
