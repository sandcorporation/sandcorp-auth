"""Stored secrets under sandcorp-kit's `EncryptedField` (#171, #186).

The three secret columns (signing private key, TOTP secret, webhook secret) are written and read
sealed only. The old Fernet columns are gone from the models and from the database; the data
migrations that sealed them (`accounts.0009`, `oauth.0017`) still fill the sealed column from them
on a database that has Fernet-only rows, and the migrations that drop them refuse to run over a
row with no sealed value.
"""

import importlib
import io
import os
from datetime import UTC, datetime
from typing import Any

import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
from services.crypto import pack, unpack
from services.signing import (
    active_signing_key,
    b64url,
    create_signing_key,
    list_signing_keys,
    rotate_signing_key,
)
from tests.conftest import closed_confidential_client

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
# What the release before this one (#189) had: Fernet columns out of the models, still in the DB.
PREVIOUS = [
    ("oauth", "0018_secret_fernet_columns_unmodeled"),
    ("accounts", "0010_totp_secret_fernet_column_unmodeled"),
]
FERNET_KEY = "dGVzdC1vbmx5LXNpZ25pbmcta2V5LWVuY3J5cHRpb24="  # throwaway; only the old migrations


def stored(model: type, pk: int, column: str) -> str:
    """The value as the database holds it (not unsealed)."""
    table = model._meta.db_table  # type: ignore[attr-defined]
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {column} FROM {table} WHERE id = %s", [pk])  # noqa: S608
        value = cursor.fetchone()[0]
    return value.decode() if isinstance(value, bytes) else str(value)


@pytest.fixture(autouse=True)
def fernet_key(settings: Any) -> None:
    """The app needs no Fernet key; only the old data migrations read one, and only these tests
    run them."""
    settings.SIGNING_KEY_ENCRYPTION_KEY = FERNET_KEY


def fernet(raw: bytes) -> bytes:
    """What the Fernet column held (the migrations still read it)."""
    return Fernet(FERNET_KEY).encrypt(raw)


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


def test_the_fernet_columns_are_gone_from_the_database() -> None:
    with connection.cursor() as cursor:
        for table, column in [
            ("oauth_signingkey", "private_key_encrypted"),
            ("accounts_totpdevice", "secret_encrypted"),
            ("oauth_client", "webhook_secret_encrypted"),
        ]:
            names = [c.name for c in connection.introspection.get_table_description(cursor, table)]
            assert column not in names, column


def test_a_secret_that_must_exist_cannot_be_stored_empty() -> None:
    """The sealed columns of the signing key and the TOTP secret are NOT NULL; the webhook's stays
    nullable (a client without a webhook has no secret)."""
    with connection.cursor() as cursor:
        for table, column, nullable in [
            ("oauth_signingkey", "private_key_sealed", False),
            ("accounts_totpdevice", "secret_sealed", False),
            ("oauth_client", "webhook_secret_sealed", True),
        ]:
            described = connection.introspection.get_table_description(cursor, table)
            assert bool(next(c for c in described if c.name == column).null_ok) is nullable, column


def test_a_row_the_previous_release_writes_is_inserted_and_read() -> None:
    """The release before this one (its models have no Fernet column) keeps inserting and saving
    rows during a roll-over, and this release reads them."""
    apps = historical(PREVIOUS)
    public = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw()
    row = apps.get_model("oauth", "SigningKey").objects.create(
        kid="previous-release",
        public_key=b64url(public),
        private_key_sealed=pack(SEED),
        created_at="2026-01-01T00:00:00Z",
        active=True,
    )
    row.created_at = "2026-01-02T00:00:00Z"
    row.save()  # a whole-row save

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

    client = closed_confidential_client("site", ["https://site.example/cb"], actor="test").client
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


def test_a_webhook_without_a_sealed_secret_has_none_to_read() -> None:
    site = closed_confidential_client("site", ["https://site.example/cb"], actor="test").client
    Client.objects.filter(pk=site.pk).update(webhook_url="https://site.example/hook")
    site.refresh_from_db()

    assert site.webhook_secret_sealed is None and webhooks.webhook_secret(site) is None


def _migrate_to_head() -> None:
    """What `migrate` does for the schema, without its checks and post-migrate signals."""
    executor = MigrationExecutor(connection)
    executor.migrate(executor.loader.graph.leaf_nodes())


def _migrate(targets: list[tuple[str, str]]) -> Any:
    executor = MigrationExecutor(connection)
    return executor.migrate(targets).apps  # the state it ends in; no second render


def _turn_off_for_the_walk_back() -> None:
    """Going back past 0024 drops every site link, and an active client without one stops the
    way forward again (0028, #245)."""
    Client.objects.update(active=False)


# Walking the schema back renders the model state once per migration, so it is preparation in a
# fixture: the CPU budget measures the test body, and every new migration makes the walk longer.


@pytest.fixture
def before_sealing(schema_back_at_head: None) -> tuple[Client, Any]:
    """A confidential client, then the schema as it was before the secrets were sealed. The client
    is made first: the current model has columns the old schema lacks (#212)."""
    site = closed_confidential_client("site", ["https://site.example/cb"], actor="test").client
    _turn_off_for_the_walk_back()
    return site, _migrate(BEFORE_SEALING)


@pytest.fixture
def sealed_schema(schema_back_at_head: None) -> Any:
    """The schema as the sealing migrations left it: Fernet columns back, sealed ones nullable."""
    return _migrate(SEALED)


@pytest.fixture
def previous_release(schema_back_at_head: None) -> Client:
    """Two clients without a webhook, then one step back: the Fernet columns are still in the
    database. Returns the one the test gives a webhook URL."""
    closed_confidential_client("plain", ["https://plain.example/cb"], actor="test")
    hooked = closed_confidential_client("hooked", ["https://hooked.example/cb"], actor="t").client
    _turn_off_for_the_walk_back()
    _migrate(PREVIOUS)
    return hooked


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_migration_chain_seals_fernet_rows_and_leaves_kid_and_jwks_alone(
    client: HttpClient,
    capsys: pytest.CaptureFixture[str],
    before_sealing: tuple[Client, Any],
) -> None:
    site, apps = before_sealing
    fernet_signing_key(apps)
    owner = User.objects.create(username="owner-chain")
    totp_secret = "JBSWY3DPEHPK3PXP"
    device = apps.get_model("accounts", "TotpDevice").objects.create(
        user_id=owner.pk, secret_encrypted=fernet(totp_secret.encode()), created_at=NOW
    )
    apps.get_model("oauth", "Client").objects.filter(pk=site.pk).update(
        webhook_url="https://site.example/hook", webhook_secret_encrypted=fernet(b"hook-secret")
    )

    _migrate(SEALED)
    printed = capsys.readouterr().out
    assert "accounts.TotpDevice.secret_encrypted: filled=1 skipped=0 failed=0" in printed
    assert "oauth.SigningKey.private_key_encrypted: filled=1 skipped=0 failed=0" in printed
    assert "oauth.Client.webhook_secret_encrypted: filled=1" in printed
    public = b64url(Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes_raw())

    _migrate_to_head()  # the rest: Fernet columns out, sealed ones NOT NULL

    assert client.get("/.well-known/jwks.json").json() == {  # the key, unchanged
        "keys": [
            {
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "fernet-kid",
                "x": public,
                "alg": "EdDSA",
                "use": "sig",
            }
        ]
    }
    assert [row.kid for row in list_signing_keys()] == ["fernet-kid"]
    site.refresh_from_db()
    device = TotpDevice.objects.get(pk=device.pk)
    assert totp.secret_of(device) == totp_secret  # what the login reads
    assert webhooks.webhook_secret(site) == "hook-secret"
    assert active_signing_key().private_key.private_bytes_raw() == SEED
    assert stored(TotpDevice, device.pk, "secret_sealed").startswith("enc1:k1:")


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_data_migration_fails_without_keys_or_on_an_unreadable_value_with_counts_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], sealed_schema: Any
) -> None:
    migration = importlib.import_module("oauth.migrations.0017_seal_secrets")
    apps = sealed_schema
    capsys.readouterr()  # nothing from the preparation
    try:
        fernet_signing_key(apps)
        monkeypatch.setenv("KIT_ENCRYPTION_KEYS", "")
        with pytest.raises(secret_backfill.KitKeysUnusable):
            migration.seal(apps, connection.schema_editor)
        monkeypatch.setenv("KIT_ENCRYPTION_KEYS", FIRST_KEY)
        apps.get_model("oauth", "SigningKey").objects.all().delete()

        fernet_signing_key(apps, token=b"garbage-SECRETMARK")
        with pytest.raises(secret_backfill.BackfillFailed) as raised:
            migration.seal(apps, connection.schema_editor)
        assert "failed=1" in capsys.readouterr().out
        assert "SECRETMARK" not in str(raised.value)
        apps.get_model("oauth", "SigningKey").objects.all().delete()

        fernet_signing_key(apps)
        migration.seal(apps, connection.schema_editor)
        assert "private_key_encrypted: filled=1 skipped=0 failed=0" in capsys.readouterr().out
        migration.seal(apps, connection.schema_editor)  # a second run finds nothing
        assert "private_key_encrypted: filled=0 skipped=1 failed=0" in capsys.readouterr().out
        row = apps.get_model("oauth", "SigningKey").objects.get()
        assert unpack(row.private_key_sealed) == SEED  # the historical field opens it on load
    finally:  # a row with no sealed value would stop the way back to head
        apps.get_model("oauth", "SigningKey").objects.all().delete()


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_drop_migrations_stop_at_a_row_that_has_no_sealed_value(sealed_schema: Any) -> None:
    """The Fernet columns hold the only copy of a secret that was never sealed — dropping them
    would lose it, so the migration that drops them stops instead."""
    apps = sealed_schema
    fernet_signing_key(apps)  # sealed column left empty
    owner = User.objects.create(username="owner-drop")
    apps.get_model("accounts", "TotpDevice").objects.create(
        user_id=owner.pk, secret_encrypted=fernet(b"JBSWY3DPEHPK3PXP"), created_at=NOW
    )
    try:
        with pytest.raises(RuntimeError, match="no sealed value") as raised:
            MigrationExecutor(connection).migrate([("oauth", "0019_drop_secret_fernet_columns")])
        assert "oauth_signingkey" in str(raised.value) or "SigningKey" in str(raised.value)
        with pytest.raises(RuntimeError, match="no sealed value"):
            MigrationExecutor(connection).migrate(
                [("accounts", "0011_drop_totp_secret_fernet_column")]
            )
        with connection.cursor() as cursor:
            names = [
                c.name
                for c in connection.introspection.get_table_description(cursor, "oauth_signingkey")
            ]
        assert "private_key_encrypted" in names  # nothing was dropped
    finally:
        apps.get_model("oauth", "SigningKey").objects.all().delete()
        apps.get_model("accounts", "TotpDevice").objects.all().delete()


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_drop_migration_checks_the_webhook_secret_of_a_client_that_has_a_webhook(
    previous_release: Client,
) -> None:
    """A client with a URL and no sealed secret stops the migration; a client without a webhook
    (empty sealed column, the usual case) does not."""
    hooked = previous_release
    Client.objects.filter(pk=hooked.pk).update(webhook_url="https://hooked.example/hook")
    try:
        with pytest.raises(RuntimeError, match="webhook URL and no sealed webhook secret"):
            MigrationExecutor(connection).migrate([("oauth", "0019_drop_secret_fernet_columns")])
        assert "webhook_secret_encrypted" in _columns("oauth_client")  # nothing was dropped

        Client.objects.filter(pk=hooked.pk).update(webhook_url="")  # now only the plain kind left
        MigrationExecutor(connection).migrate([("oauth", "0019_drop_secret_fernet_columns")])
        assert "webhook_secret_encrypted" not in _columns("oauth_client")
    finally:
        Client.objects.filter(pk=hooked.pk).update(webhook_url="")  # nothing may stop the way up


@pytest.fixture
def stopped_halfway(schema_back_at_head: None) -> None:
    """The Fernet columns out of the models, still in the database — except the one a `migrate`
    that died in the middle had already dropped."""
    _migrate(PREVIOUS)
    with connection.cursor() as cursor:
        cursor.execute("ALTER TABLE oauth_signingkey DROP COLUMN private_key_encrypted")


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
@pytest.mark.usefixtures("stopped_halfway")
def test_a_drop_migration_that_stopped_halfway_runs_again_and_finishes() -> None:
    """MySQL commits each DDL statement alone: if the process dies after one column went, the
    next `migrate` runs the migration from the top and must not fail on the missing column."""
    MigrationExecutor(connection).migrate(
        [
            ("oauth", "0019_drop_secret_fernet_columns"),
            ("accounts", "0011_drop_totp_secret_fernet_column"),
        ]
    )
    assert "webhook_secret_encrypted" not in _columns("oauth_client")
    assert "private_key_encrypted" not in _columns("oauth_signingkey")
    assert "secret_encrypted" not in _columns("accounts_totpdevice")


def _columns(table: str) -> list[str]:
    with connection.cursor() as cursor:
        return [c.name for c in connection.introspection.get_table_description(cursor, table)]


def test_a_retired_signing_key_that_cannot_be_opened_is_not_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a lost key bundle the retired keys stay sealed with the lost key. Nothing reads their
    private half (the JWKS carries the public one), so status counts them apart and exits 0 —
    while a signing key that is active and cannot be opened still fails."""
    old = create_signing_key()
    monkeypatch.setenv("KIT_ENCRYPTION_KEYS", "k9:" + SECOND_KEY.split(":")[1])  # k1 is lost
    rotate_signing_key()  # a new active key sealed with k9; the old one is retired
    out = io.StringIO()

    call_command("secrets", "status", stdout=out)

    text = out.getvalue()
    assert "oauth.SigningKey.private_key_sealed: rows=2 empty=0 unopenable=0" in text
    assert "retired_unopenable=1" in text
    assert stored(SigningKey, old.pk, "private_key_sealed").startswith("enc1:k1:")  # left alone

    SigningKey.objects.filter(active=True).update(active=False)
    SigningKey.objects.filter(pk=old.pk).update(
        active=True, retired_at=None
    )  # the lost one is live
    with pytest.raises(CommandError):
        call_command("secrets", "status", stdout=io.StringIO())


def test_a_wrong_kit_key_does_not_stop_the_reads_that_need_no_secret(
    client: HttpClient, monkeypatch: pytest.MonkeyPatch, owner: User
) -> None:
    key = create_signing_key()
    device = totp.enrollment_device(owner)
    site = closed_confidential_client("site", ["https://site.example/cb"], actor="test").client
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
    site = closed_confidential_client("site", ["https://site.example/cb"], actor="test").client
    Client.objects.filter(pk=site.pk).update(webhook_url="https://site.example/hook")
    out = io.StringIO()

    with pytest.raises(CommandError):
        call_command("secrets", "status", stdout=out)

    assert "oauth.Client.webhook_secret_sealed: rows=0 empty=1" in out.getvalue()


def test_status_does_not_count_a_client_without_a_webhook_as_missing() -> None:
    closed_confidential_client("site", ["https://site.example/cb"], actor="test")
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
