"""Stored secrets under sandcorp-kit's `EncryptedField` (#171, #186).

The three secret columns (signing private key, TOTP secret, webhook secret) are written and read
sealed only. The old Fernet columns are gone from the models (they stay in the database, nullable,
until the next release drops them); the data migrations still fill the sealed column from them on
a database that has Fernet-only rows.
"""

import importlib
import io
import os
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from django.contrib.auth.models import User
from django.core.exceptions import FieldDoesNotExist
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
from services.crypto import pack, unpack
from services.signing import active_signing_key, b64url, create_signing_key, list_signing_keys

pytestmark = pytest.mark.django_db

SEED = bytes(range(32))
NOW = datetime(2026, 1, 1, tzinfo=UTC)
SECOND_KEY = "k2:c2Vjb25kLXRlc3Qtb25seS1raXQta2V5LTMyYnl0ZXM"  # a throwaway key
FIRST_KEY = os.environ["KIT_ENCRYPTION_KEYS"]
BEFORE_SEALING = [
    ("oauth", "0016_sealed_secret_columns"),
    ("accounts", "0008_sealed_secret_columns"),
]
SEALED = [("oauth", "0017_seal_secrets"), ("accounts", "0009_seal_totp_secret")]


def stored(model: type, pk: int, column: str) -> str:
    """The value as the database holds it (not unsealed)."""
    table = model._meta.db_table  # type: ignore[attr-defined]
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {column} FROM {table} WHERE id = %s", [pk])  # noqa: S608
        value = cursor.fetchone()[0]
    return value.decode() if isinstance(value, bytes) else str(value)


def fernet(raw: bytes) -> bytes:
    """What the Fernet column held (the migrations still read it)."""
    return Fernet(settings.SIGNING_KEY_ENCRYPTION_KEY).encrypt(raw)


def historical(targets: list[tuple[str, str]]) -> Any:
    """The apps registry as the migrations `targets` left it (models with the Fernet columns)."""
    return MigrationExecutor(connection).loader.project_state(targets).apps


def fernet_signing_key(apps: Any, token: bytes | None = None) -> None:
    """A signing key as the releases before #171 stored it: Fernet column only."""
    public = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw()
    apps.get_model("oauth", "SigningKey").objects.create(
        kid="fernet-kid",
        public_key=b64url(public),
        private_key_encrypted=token if token is not None else fernet(SEED),
        created_at="2026-01-01T00:00:00Z",
        active=True,
    )


def test_the_models_no_longer_have_the_fernet_columns() -> None:
    for model, name in [
        (SigningKey, "private_key_encrypted"),
        (TotpDevice, "secret_encrypted"),
        (Client, "webhook_secret_encrypted"),
    ]:
        with pytest.raises(FieldDoesNotExist):
            model._meta.get_field(name)


def test_the_fernet_columns_are_nullable_so_a_new_row_needs_no_value() -> None:
    """A release that still knows the column (a roll-over) inserts it; this one never does."""
    with connection.cursor() as cursor:
        for table, column in [
            ("oauth_signingkey", "private_key_encrypted"),
            ("accounts_totpdevice", "secret_encrypted"),
            ("oauth_client", "webhook_secret_encrypted"),
        ]:
            columns = connection.introspection.get_table_description(cursor, table)
            assert next(c for c in columns if c.name == column).null_ok, column


def test_a_row_the_previous_release_writes_is_inserted_and_read() -> None:
    """The release before this one writes both columns (its models still have the Fernet one);
    it keeps inserting and saving rows during a roll-over, and this release reads them."""
    apps = historical(SEALED)
    public = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw()
    row = apps.get_model("oauth", "SigningKey").objects.create(
        kid="previous-release",
        public_key=b64url(public),
        private_key_encrypted=fernet(SEED),
        private_key_sealed=pack(SEED),
        created_at="2026-01-01T00:00:00Z",
        active=True,
    )
    row.created_at = "2026-01-02T00:00:00Z"
    row.save()  # a whole-row save, Fernet column included

    assert active_signing_key().private_key.private_bytes_raw() == SEED


def test_new_secrets_are_sealed_and_read_back() -> None:
    key = create_signing_key()
    key.refresh_from_db()

    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k1:")
    seed = unpack(reveal(key, "private_key_sealed") or "")
    assert active_signing_key().private_key.private_bytes_raw() == seed


def test_nothing_readable_sits_in_the_sealed_column() -> None:
    key = create_signing_key()
    seed = active_signing_key().private_key.private_bytes_raw()

    raw = stored(SigningKey, key.pk, "private_key_sealed")

    assert pack(seed) not in raw and seed.hex() not in raw


def test_totp_and_webhook_secrets_are_sealed_and_read_back(owner: User) -> None:
    device = totp.enrollment_device(owner)
    secret = totp.secret_of(device)
    device.refresh_from_db()
    assert stored(TotpDevice, device.pk, "secret_sealed").startswith("enc1:")
    assert totp.secret_of(device) == secret

    client = create_confidential_client("site", ["https://site.example/cb"], actor="test").client
    shown = webhooks.set_webhook(
        client, url="https://site.example/hook", rotate_secret=False, actor="owner"
    )
    client.refresh_from_db()
    assert shown is not None and webhooks.webhook_secret(client) == shown
    assert stored(Client, client.pk, "webhook_secret_sealed").startswith("enc1:")

    webhooks.set_webhook(client, url="", rotate_secret=False, actor="owner")
    client.refresh_from_db()
    assert client.webhook_secret_sealed is None and webhooks.webhook_secret(client) is None


def test_a_sealed_value_does_not_open_in_another_column() -> None:
    key = create_signing_key()
    sealed_text = stored(SigningKey, key.pk, "private_key_sealed")

    with pytest.raises(kit_crypto.DecryptionFailed):
        kit_crypto.unseal(sealed_text, "accounts.totpdevice.secret_sealed")


def test_a_row_without_a_sealed_value_has_no_secret_to_read() -> None:
    key = create_signing_key()
    SigningKey.objects.filter(pk=key.pk).update(private_key_sealed=None)

    with pytest.raises(ValueError, match="empty"):
        active_signing_key()


def test_the_data_migration_fills_prints_counts_and_fails_without_keys(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    migration = importlib.import_module("oauth.migrations.0017_seal_secrets")
    apps = historical(SEALED)
    fernet_signing_key(apps)

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", "")
    with pytest.raises(secret_backfill.KitKeysUnusable):
        migration.seal(apps, connection.schema_editor)
    assert SigningKey.objects.filter(private_key_sealed__isnull=False).count() == 0

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", FIRST_KEY)
    migration.seal(apps, connection.schema_editor)
    out = capsys.readouterr().out
    assert "oauth.SigningKey.private_key_encrypted: filled=1 skipped=0 failed=0" in out
    assert "oauth.Client.webhook_secret_encrypted: filled=0 skipped=0 failed=0" in out
    assert active_signing_key().private_key.private_bytes_raw() == SEED
    migration.seal(apps, connection.schema_editor)  # a second run finds nothing
    assert "private_key_encrypted: filled=0 skipped=1 failed=0" in capsys.readouterr().out


def test_the_data_migration_stops_on_an_unreadable_value(
    capsys: pytest.CaptureFixture[str],
) -> None:
    migration = importlib.import_module("oauth.migrations.0017_seal_secrets")
    apps = historical(SEALED)
    fernet_signing_key(apps, token=b"garbage-SECRETMARK")

    with pytest.raises(secret_backfill.BackfillFailed) as raised:
        migration.seal(apps, connection.schema_editor)

    assert "failed=1" in capsys.readouterr().out
    assert "SECRETMARK" not in str(raised.value)


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_migration_chain_seals_fernet_rows_and_leaves_kid_and_jwks_alone(
    client: HttpClient, capsys: pytest.CaptureFixture[str]
) -> None:
    executor = MigrationExecutor(connection)
    executor.migrate(BEFORE_SEALING)
    apps = executor.loader.project_state(BEFORE_SEALING).apps
    fernet_signing_key(apps)
    owner = User.objects.create(username="owner-chain")
    totp_secret = "JBSWY3DPEHPK3PXP"
    device = apps.get_model("accounts", "TotpDevice").objects.create(
        user_id=owner.pk, secret_encrypted=fernet(totp_secret.encode()), created_at=NOW
    )
    site = create_confidential_client("site", ["https://site.example/cb"], actor="test").client
    apps.get_model("oauth", "Client").objects.filter(pk=site.pk).update(
        webhook_url="https://site.example/hook", webhook_secret_encrypted=fernet(b"hook-secret")
    )

    MigrationExecutor(connection).migrate(SEALED)
    printed = capsys.readouterr().out
    assert "accounts.TotpDevice.secret_encrypted: filled=1 skipped=0 failed=0" in printed
    assert "oauth.SigningKey.private_key_encrypted: filled=1 skipped=0 failed=0" in printed
    assert "oauth.Client.webhook_secret_encrypted: filled=1" in printed
    jwks_before = client.get("/.well-known/jwks.json").content

    call_command(
        "migrate", verbosity=0
    )  # the rest of the chain: the Fernet columns leave the models

    assert client.get("/.well-known/jwks.json").content == jwks_before  # byte for byte
    assert [row.kid for row in list_signing_keys()] == ["fernet-kid"]
    site.refresh_from_db()
    device = TotpDevice.objects.get(pk=device.pk)
    assert totp.secret_of(device) == totp_secret  # what the login reads
    assert webhooks.webhook_secret(site) == "hook-secret"
    assert active_signing_key().private_key.private_bytes_raw() == SEED
    assert stored(TotpDevice, device.pk, "secret_sealed").startswith("enc1:k1:")


def test_a_wrong_kit_key_does_not_stop_the_reads_that_need_no_secret(
    client: HttpClient, monkeypatch: pytest.MonkeyPatch, owner: User
) -> None:
    key = create_signing_key()
    device = totp.enrollment_device(owner)
    site = create_confidential_client("site", ["https://site.example/cb"], actor="test").client
    webhooks.set_webhook(site, url="https://site.example/hook", rotate_secret=False, actor="test")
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
    # …and only what needs the secret itself fails.
    with pytest.raises(kit_crypto.DecryptionFailed):
        active_signing_key()
    with pytest.raises(kit_crypto.DecryptionFailed):
        totp.secret_of(TotpDevice.objects.get(pk=device.pk))
    with pytest.raises(kit_crypto.DecryptionFailed):
        webhooks.webhook_secret(loaded)


def test_status_counts_rows_and_key_ids_and_reads_only() -> None:
    key = create_signing_key()
    out = io.StringIO()

    call_command("secrets", "status", stdout=out)

    text = out.getvalue()
    assert "쓰기 키: k1" in text
    assert "oauth.SigningKey.private_key_sealed: rows=1 empty=0 unopenable=0 stale_key=0" in text
    assert "키 k1: 1" in text
    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k1:")


def test_status_fails_on_a_secret_that_is_missing() -> None:
    key = create_signing_key()
    SigningKey.objects.filter(pk=key.pk).update(private_key_sealed=None)
    out = io.StringIO()

    with pytest.raises(CommandError):
        call_command("secrets", "status", stdout=out)

    assert "oauth.SigningKey.private_key_sealed: rows=0 empty=1" in out.getvalue()


def test_status_does_not_count_a_client_without_a_webhook_as_missing() -> None:
    create_confidential_client("site", ["https://site.example/cb"], actor="test")
    out = io.StringIO()

    call_command("secrets", "status", stdout=out)

    assert "oauth.Client.webhook_secret_sealed: rows=0 empty=0" in out.getvalue()


def test_status_stops_without_the_kit_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    create_signing_key()
    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", "")

    with pytest.raises(CommandError):
        call_command("secrets", "status", stdout=io.StringIO())
    with pytest.raises(CommandError):
        call_command("secrets", "reseal", stdout=io.StringIO())


def test_key_rotation_reseals_rows_under_the_new_write_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = create_signing_key()
    seed = active_signing_key().private_key.private_bytes_raw()
    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k1:")

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", f"{SECOND_KEY},{FIRST_KEY}")  # k2 writes, k1 reads
    out = io.StringIO()
    call_command("secrets", "status", stdout=out)
    assert "쓰기 키: k2" in out.getvalue() and "키 k1: 1" in out.getvalue()
    assert "stale_key=1" in out.getvalue()

    call_command("secrets", "reseal", stdout=io.StringIO())

    assert stored(SigningKey, key.pk, "private_key_sealed").startswith("enc1:k2:")
    assert active_signing_key().private_key.private_bytes_raw() == seed

    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", SECOND_KEY)  # k1 left the bundle: nothing needs it
    assert active_signing_key().private_key.private_bytes_raw() == seed
    again = io.StringIO()
    call_command("secrets", "reseal", stdout=again)
    assert "resealed=0" in again.getvalue()


def test_a_row_sealed_by_a_key_no_longer_in_the_bundle_is_reported_and_left_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = create_signing_key()
    before = stored(SigningKey, key.pk, "private_key_sealed")
    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", SECOND_KEY)  # k1 dropped too early

    status = io.StringIO()
    with pytest.raises(CommandError):  # there is no other copy to seal it from
        call_command("secrets", "status", stdout=status)
    assert "unopenable=1" in status.getvalue()
    with pytest.raises(CommandError):
        call_command("secrets", "reseal", stdout=io.StringIO())

    assert stored(SigningKey, key.pk, "private_key_sealed") == before


def test_reseal_does_not_overwrite_a_value_changed_while_it_ran(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = create_signing_key()
    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", f"{SECOND_KEY},{FIRST_KEY}")
    from core import sealed_columns

    real_reveal = sealed_columns.reveal_text

    def reveal_then_rotate(column: Any, stored_text: str) -> str:
        plain = real_reveal(column, stored_text)
        other = bytes(range(1, 33))
        SigningKey.objects.filter(pk=key.pk).update(private_key_sealed=pack(other))
        return plain

    monkeypatch.setattr(sealed_columns, "reveal_text", reveal_then_rotate)
    call_command("secrets", "reseal", stdout=io.StringIO())

    key.refresh_from_db()
    assert unpack(reveal(key, "private_key_sealed") or "") == bytes(range(1, 33))
