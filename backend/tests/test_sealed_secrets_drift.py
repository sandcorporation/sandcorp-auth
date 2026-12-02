"""The old release only knows the Fernet column (#171, review of #187).

While both columns exist the Fernet one is the truth: a release that has not heard of the sealed
column (a roll-over, a rollback) rotates a secret by writing the Fernet column alone, and the
new code must use that value, not the sealed copy left behind.
"""

import io

import pytest
from django.core.management import CommandError, call_command

from core import secret_backfill
from oauth.models import Client, SigningKey
from services import webhooks
from services.confidential_clients import create_confidential_client
from services.crypto import decrypt_secret, encrypt_secret
from services.signing import active_signing_key, create_signing_key

pytestmark = pytest.mark.django_db


def hooked_client() -> tuple[Client, str]:
    client = create_confidential_client("site", ["https://site.example/cb"], actor="test").client
    secret = webhooks.set_webhook(
        client, url="https://site.example/hook", rotate_secret=False, actor="test"
    )
    assert secret is not None
    return client, secret


def rotate_like_the_old_release(client: Client, new_secret: str) -> None:
    """What the previous release does for `--rotate-secret`: the Fernet column only."""
    Client.objects.filter(pk=client.pk).update(
        webhook_secret_encrypted=encrypt_secret(new_secret.encode())
    )


def test_a_secret_the_old_release_rotated_is_read_from_the_fernet_column() -> None:
    client, _ = hooked_client()
    rotate_like_the_old_release(client, "rotated-by-the-old-release")
    client.refresh_from_db()

    assert webhooks.webhook_secret(client) == "rotated-by-the-old-release"


def test_a_signing_seed_only_the_old_release_changed_is_read_from_the_fernet_column() -> None:
    key = create_signing_key()
    other = bytes(range(32))
    SigningKey.objects.filter(pk=key.pk).update(private_key_encrypted=encrypt_secret(other))

    assert active_signing_key().private_key.private_bytes_raw() == other


def test_status_counts_the_rows_where_the_two_columns_disagree() -> None:
    client, _ = hooked_client()
    rotate_like_the_old_release(client, "rotated-by-the-old-release")
    out = io.StringIO()

    with pytest.raises(CommandError):
        call_command("secrets", "status", stdout=out)

    lines = out.getvalue().splitlines()
    at = lines.index("oauth.Client.webhook_secret_encrypted: to_fill=0 skipped=1 failed=0")
    assert lines[at + 1] == "  mismatch=1 unopenable=0 stale_key=0"


def test_reseal_seals_a_disagreeing_row_again_from_the_fernet_value() -> None:
    client, _ = hooked_client()
    rotate_like_the_old_release(client, "rotated-by-the-old-release")

    call_command("secrets", "reseal", stdout=io.StringIO())

    out = io.StringIO()
    call_command("secrets", "status", stdout=out)  # exit code 0: nothing left to fix
    assert "mismatch=0" in out.getvalue()
    column = secret_backfill.real_columns()[2]
    assert secret_backfill.survey(column).mismatch == 0


def test_reseal_does_not_write_back_an_old_value_when_the_secret_rotates_meanwhile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _ = hooked_client()
    rotate_like_the_old_release(client, "rotated-by-the-old-release")
    real_decrypt = decrypt_secret
    state = {"rotated": False}

    def decrypt_then_rotate(token: bytes) -> bytes:
        plain = real_decrypt(token)  # `reseal` has now read the old value…
        if not state["rotated"]:
            state["rotated"] = True
            fresh = Client.objects.get(pk=client.pk)  # …and the owner rotates before it writes
            webhooks.set_webhook(fresh, url=None, rotate_secret=True, actor="owner")
        return plain

    monkeypatch.setattr("core.secret_backfill.decrypt_secret", decrypt_then_rotate)
    secret_backfill.reseal(secret_backfill.real_columns()[2])
    monkeypatch.undo()

    fresh = Client.objects.get(pk=client.pk)
    column = secret_backfill.real_columns()[2]
    assert secret_backfill.survey(column).mismatch == 0  # sealed copy = the rotated secret
    assert webhooks.webhook_secret(fresh) != "rotated-by-the-old-release"
