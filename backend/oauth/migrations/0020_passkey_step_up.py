"""The per-app 「패스키로 step-up 대신」 switch and `via_passkey` on codes and refresh tokens
(#212, spec #210). Existing clients get the switch on: no passkey exists yet, so the release
alone changes nothing."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("oauth", "0019_drop_secret_fernet_columns")]

    operations = [
        migrations.AddField(
            model_name="client",
            name="passkey_step_up",
            field=models.BooleanField(
                default=True,
                help_text=(
                    "켜면 패스키로 들어온 대표에게 비밀번호+OTP를 다시 묻지 않는다. "
                    "끄면 이 앱에서는 패스키로 들어와도 비밀번호+OTP를 다시 묻는다."
                ),
                verbose_name="패스키로 step-up 대신",
            ),
        ),
        migrations.AddField(
            model_name="authorizationcode",
            name="via_passkey",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="refreshtoken",
            name="via_passkey",
            field=models.BooleanField(default=False),
        ),
    ]
