"""Stored secrets under sandcorp-kit's `EncryptedField` next to the old Fernet columns (#171).

The three secret columns (signing private key, TOTP secret, webhook secret) are written twice —
Fernet for the release before this one, sealed for this one — and read sealed-first. The
backfill (data migrations, `manage.py secrets`) seals what only has the Fernet value.
"""

import importlib
import io
import os
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.apps import apps
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import Client as HttpClient
from sandcorp_kit.core import crypto as kit_crypto

from accounts.models import TotpDevice
from core import secret_backfill
from core.sealed_field import reveal
from oauth.models import Client, SigningKey
from services import totp, webhooks
from services.confidential_clients import create_confidential_client
from services.crypto import decrypt_secret, encrypt_secret, open_secret, pack, seal, unpack
from services.signing import active_signing_key, b64url, create_signing_key, list_signing_keys

pytestmark = pytest.mark.django_db

SEED = bytes(range(32))
NOW = datetime(2026, 1, 1, tzinfo=UTC)
SECOND_KEY = "k2:c2Vjb25kLXRlc3Qtb25seS1raXQta2V5LTMyYnl0ZXM"  # a throwaway key
FIRST_KEY = os.environ["KIT_ENCRYPTION_KEYS"]


def stored(model: type, pk: int, column: str) -> str:
    """The value as the database holds it (not unsealed)."""
    table = model._meta.db_table  # type: ignore[attr-defined]
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {column} FROM {table} WHERE id = %s", [pk])  # noqa: S608
        value = cursor.fetchone()[0]
    return value.decode() if isinstance(value, bytes) else str(value)


def legacy_signing_key() -> SigningKey:
    """A signing key as the release before this one stored it: Fernet only."""
    public = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw()
    return SigningKey.objects.create(
        kid="legacy-kid",
        public_key=b64url(public),
        private_key_encrypted=encrypt_secret(SEED),
        created_at="2026-01-01T00:00:00Z",
        active=True,
    )


def test_new_secrets_are_written_to_both_columns() -> None:
    key = create_signing_key()
    key.refresh_from_db()

    assert key.private_key_sealed
    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k1:")
    seed = unpack(reveal(key, "private_key_sealed") or "")
    assert decrypt_secret(bytes(key.private_key_encrypted)) == seed  # the previous release reads it


def test_nothing_readable_sits_in_the_sealed_column() -> None:
    key = create_signing_key()
    seed = decrypt_secret(bytes(key.private_key_encrypted))

    raw = stored(SigningKey, key.pk, "private_key_sealed")

    assert pack(seed) not in raw and seed.hex() not in raw


def test_a_row_only_the_old_release_wrote_is_still_read() -> None:
    legacy_signing_key()

    assert active_signing_key().private_key.private_bytes_raw() == SEED


def test_totp_and_webhook_secrets_are_sealed_and_read_back(owner: User) -> None:
    device = totp.enrollment_device(owner)
    secret = totp.secret_of(device)
    device.refresh_from_db()
    assert device.secret_sealed and stored(TotpDevice, device.pk, "secret_sealed").startswith(
        "enc1:"
    )
    assert decrypt_secret(bytes(device.secret_encrypted)).decode() == secret

    client = create_confidential_client("site", ["https://site.example/cb"], actor="test").client
    shown = webhooks.set_webhook(
        client, url="https://site.example/hook", rotate_secret=False, actor="owner"
    )
    client.refresh_from_db()
    assert shown is not None and webhooks.webhook_secret(client) == shown
    assert stored(Client, client.pk, "webhook_secret_sealed").startswith("enc1:")
    assert decrypt_secret(bytes(client.webhook_secret_encrypted or b"")).decode() == shown

    webhooks.set_webhook(client, url="", rotate_secret=False, actor="owner")
    client.refresh_from_db()
    assert client.webhook_secret_encrypted is None and client.webhook_secret_sealed is None


def test_a_sealed_value_does_not_open_in_another_column() -> None:
    key = create_signing_key()
    sealed_text = stored(SigningKey, key.pk, "private_key_sealed")

    with pytest.raises(kit_crypto.DecryptionFailed):
        kit_crypto.unseal(sealed_text, "accounts.totpdevice.secret_sealed")


def test_backfill_seals_fernet_only_rows_and_signs_and_publishes_the_same(
    client: HttpClient,
) -> None:
    key = legacy_signing_key()
    before_jwks = client.get("/.well-known/jwks.json").content
    before_signature = active_signing_key().private_key.sign(b"message")

    out = io.StringIO()
    call_command("secrets", "reseal", stdout=out)

    key.refresh_from_db()
    assert key.private_key_sealed is not None
    assert "private_key_encrypted: filled=1 skipped=0 failed=0" in out.getvalue()
    assert client.get("/.well-known/jwks.json").content == before_jwks  # byte for byte
    assert active_signing_key().private_key.sign(b"message") == before_signature
    assert decrypt_secret(bytes(key.private_key_encrypted)) == SEED  # the Fernet column is kept


def test_backfill_is_idempotent() -> None:
    legacy_signing_key()
    columns = secret_backfill.real_columns()

    first = secret_backfill.fill(columns[0])
    again = secret_backfill.fill(columns[0])

    assert (first.filled, first.skipped, first.failed) == (1, 0, 0)
    assert (again.filled, again.skipped, again.failed) == (0, 1, 0)


def test_status_only_reads_and_counts_what_the_backfill_would_do() -> None:
    legacy_signing_key()
    out = io.StringIO()

    call_command("secrets", "status", stdout=out)

    assert "private_key_encrypted: to_fill=1 skipped=0 failed=0" in out.getvalue()
    assert SigningKey.objects.filter(private_key_sealed__isnull=False).count() == 0


def test_a_fernet_value_that_cannot_be_read_stops_the_backfill_with_counts_only() -> None:
    SigningKey.objects.create(
        kid="broken",
        public_key="AAAA",
        private_key_encrypted=b"not-a-fernet-token-SECRETMARK",
        created_at="2026-01-01T00:00:00Z",
    )
    out = io.StringIO()

    with pytest.raises(CommandError) as raised:
        call_command("secrets", "status", stdout=out)

    assert "failed=1" in out.getvalue()
    assert "SECRETMARK" not in out.getvalue() + str(raised.value)


def test_status_and_backfill_stop_without_the_kit_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    legacy_signing_key()
    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", "")

    with pytest.raises(CommandError):
        call_command("secrets", "status", stdout=io.StringIO())
    with pytest.raises(secret_backfill.KitKeysUnusable) as raised:
        secret_backfill.fill(secret_backfill.real_columns()[0])

    assert "KIT_ENCRYPTION_KEYS" in str(raised.value)
    assert SigningKey.objects.filter(private_key_sealed__isnull=False).count() == 0


def test_the_data_migration_fills_prints_counts_and_fails_without_keys(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    migration = importlib.import_module("oauth.migrations.0017_seal_secrets")
    legacy_signing_key()

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", "")
    with pytest.raises(secret_backfill.KitKeysUnusable):
        migration.seal(apps, connection.schema_editor)
    assert SigningKey.objects.filter(private_key_sealed__isnull=False).count() == 0

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", FIRST_KEY)
    migration.seal(apps, connection.schema_editor)
    out = capsys.readouterr().out
    assert "oauth.SigningKey.private_key_encrypted: filled=1 skipped=0 failed=0" in out
    assert "oauth.Client.webhook_secret_encrypted: filled=0 skipped=0 failed=0" in out
    assert SigningKey.objects.filter(private_key_sealed__isnull=False).count() == 1


def test_the_data_migration_stops_on_an_unreadable_value(
    capsys: pytest.CaptureFixture[str],
) -> None:
    migration = importlib.import_module("oauth.migrations.0017_seal_secrets")
    SigningKey.objects.create(
        kid="broken",
        public_key="AAAA",
        private_key_encrypted=b"garbage-SECRETMARK",
        created_at="2026-01-01T00:00:00Z",
    )

    with pytest.raises(secret_backfill.BackfillFailed) as raised:
        migration.seal(apps, connection.schema_editor)

    assert "failed=1" in capsys.readouterr().out
    assert "SECRETMARK" not in str(raised.value)


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_migration_chain_fills_a_database_that_only_has_fernet_rows(
    capsys: pytest.CaptureFixture[str],
) -> None:
    back = [("oauth", "0016_sealed_secret_columns"), ("accounts", "0008_sealed_secret_columns")]
    MigrationExecutor(connection).migrate(back)  # before the backfills
    legacy_signing_key()
    owner = User.objects.create(username="owner-chain")
    totp_secret = "JBSWY3DPEHPK3PXP"
    device = TotpDevice.objects.create(
        user=owner, secret_encrypted=encrypt_secret(totp_secret.encode()), created_at=NOW
    )
    site = create_confidential_client("site", ["https://site.example/cb"], actor="test").client
    Client.objects.filter(pk=site.pk).update(
        webhook_url="https://site.example/hook",
        webhook_secret_encrypted=encrypt_secret(b"hook-secret"),
    )

    forward = [("oauth", "0017_seal_secrets"), ("accounts", "0009_seal_totp_secret")]
    MigrationExecutor(connection).migrate(forward)

    printed = capsys.readouterr().out
    assert "accounts.TotpDevice.secret_encrypted: filled=1 skipped=0 failed=0" in printed
    assert "oauth.SigningKey.private_key_encrypted: filled=1 skipped=0 failed=0" in printed
    assert "oauth.Client.webhook_secret_encrypted: filled=1" in printed
    device.refresh_from_db()
    site.refresh_from_db()
    assert unpack(reveal(device, "secret_sealed") or "") == totp_secret.encode()
    assert unpack(reveal(site, "webhook_secret_sealed") or "") == b"hook-secret"
    assert stored(TotpDevice, device.pk, "secret_sealed").startswith("enc1:k1:")
    assert totp.secret_of(device) == totp_secret  # what the login reads
    assert webhooks.webhook_secret(site) == "hook-secret"
    assert active_signing_key().private_key.private_bytes_raw() == SEED


def test_a_wrong_kit_key_does_not_stop_the_reads_that_need_no_secret(
    client: HttpClient, monkeypatch: pytest.MonkeyPatch, owner: User
) -> None:
    key = create_signing_key()
    seed = decrypt_secret(bytes(key.private_key_encrypted))
    device = totp.enrollment_device(owner)
    secret = totp.secret_of(device)
    site = create_confidential_client("site", ["https://site.example/cb"], actor="test").client
    hook = webhooks.set_webhook(
        site, url="https://site.example/hook", rotate_secret=False, actor="test"
    )
    before = client.get("/.well-known/jwks.json").content
    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", "k9:" + SECOND_KEY.split(":")[1])  # k1 is gone

    # Rows load without opening the sealed columns: lists, lookups, JWKS, saves all work…
    response = client.get("/.well-known/jwks.json")
    assert response.status_code == 200 and response.content == before
    assert [row.kid for row in list_signing_keys()] == [key.kid]
    loaded = Client.objects.get(pk=site.pk)
    loaded.name = "renamed"
    loaded.save()  # a whole-row save leaves the sealed text as it is
    assert stored(Client, site.pk, "webhook_secret_sealed").startswith("enc1:k1:")
    # …and what is read is the Fernet column, which needs no kit key.
    assert active_signing_key().private_key.private_bytes_raw() == seed
    assert totp.secret_of(TotpDevice.objects.get(pk=device.pk)) == secret
    assert webhooks.webhook_secret(loaded) == hook


def test_key_rotation_reseals_rows_under_the_new_write_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = create_signing_key()
    seed = decrypt_secret(bytes(key.private_key_encrypted))
    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k1:")

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", f"{SECOND_KEY},{FIRST_KEY}")  # k2 writes, k1 reads
    out = io.StringIO()
    call_command("secrets", "status", stdout=out)
    assert "쓰기 키: k2" in out.getvalue() and "키 k1: 1" in out.getvalue()

    call_command("secrets", "reseal", stdout=io.StringIO())

    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k2:")
    assert active_signing_key().private_key.private_bytes_raw() == seed

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", SECOND_KEY)  # k1 left the bundle: nothing needs it
    assert active_signing_key().private_key.private_bytes_raw() == seed
    again = io.StringIO()
    call_command("secrets", "reseal", stdout=again)
    assert "resealed=0" in again.getvalue()


def test_a_row_sealed_by_a_key_no_longer_in_the_bundle_is_sealed_again_from_the_fernet_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = create_signing_key()
    seed = decrypt_secret(bytes(key.private_key_encrypted))
    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", SECOND_KEY)  # k1 dropped too early

    status = io.StringIO()
    with pytest.raises(CommandError):  # the sealed copy cannot be opened
        call_command("secrets", "status", stdout=status)
    assert "unopenable=1" in status.getvalue()
    assert active_signing_key().private_key.private_bytes_raw() == seed  # reading never needed it

    call_command("secrets", "reseal", stdout=io.StringIO())

    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k2:")
    key.refresh_from_db()
    assert unpack(reveal(key, "private_key_sealed") or "") == seed


def test_seal_pair_matches_what_the_column_unseals_to() -> None:
    pair = seal(SEED)

    assert decrypt_secret(pair.legacy) == SEED
    assert unpack(pair.sealed) == SEED
    assert open_secret(pair.legacy) == SEED
