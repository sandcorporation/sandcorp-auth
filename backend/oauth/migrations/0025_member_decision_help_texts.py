"""Labels and help texts of the member decision by resource and site resource (#236, spec #233,
deploy B). No data and no schema change (`sqlmigrate` is a no-op), so the previous release's
containers run beside this one."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("oauth", "0024_client_site_resource"),
    ]

    operations = [
        migrations.AlterField(
            model_name="client",
            name="allows_members",
            field=models.BooleanField(
                db_default=False,
                default=False,
                help_text="로그인에 효과가 없습니다. 일반 사용자를 받으려면 「사이트 리소스」에 "
                "잇고 그 리소스의 「일반 사용자 허용」을 정하세요.",
                verbose_name="옛 일반 사용자 허용(효과 없음)",
            ),
        ),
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
                    "비워 두면 일반 사용자를 받지 않는다."
                ),
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="site_clients",
                to="oauth.resource",
                verbose_name="사이트 리소스",
            ),
        ),
        migrations.AlterField(
            model_name="resource",
            name="member_access",
            field=models.CharField(
                choices=[
                    ("closed", "닫힘"),
                    ("our_sites", "우리 사이트만"),
                    ("all_apps", "모든 AI 앱까지"),
                ],
                db_default="closed",
                default="closed",
                help_text=(
                    "닫힘: 일반 사용자에게 열지 않습니다. "
                    "우리 사이트만: 관리자가 등록한 클라이언트에게만 엽니다. "
                    "모든 AI 앱까지: 스스로 등록한 AI 앱도 연 스코프를 받습니다. "
                    "관리자가 등록한 클라이언트는 사이트 리소스가 이어져 있고 "
                    "그 값이 「우리 사이트만」 이상이어야 일반 사용자를 받으며, "
                    "다른 리소스를 요청하면 그 리소스의 값도 같아야 합니다. "
                    "값을 내리면 다음 갱신부터 끊깁니다."
                ),
                max_length=16,
                verbose_name="일반 사용자 허용",
            ),
        ),
    ]
