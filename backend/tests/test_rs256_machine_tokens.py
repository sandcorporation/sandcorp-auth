"""Machine tokens of a resource marked RS256 (#223): a signing key has an algorithm (EdDSA, RS256),
one active key per algorithm; only the client_credentials token of a resource set to RS256 is
signed with the RS256 key. Everything else stays EdDSA."""

from collections.abc import Iterator

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from django.conf import settings
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.test import Client

from audit.models import AuditEvent
from oauth.models import Resource, Scope, SigningKey
from services import signing
from services.machine_clients import MACHINE, create_machine_client, set_machine_token_alg
from services.signing import (
    EDDSA,
    RS256,
    ActiveSigningKeyExists,
    NoActiveSigningKey,
    active_signing_key,
    create_signing_key,
    published_jwks,
    rotate_signing_key,
)
from services.tokens import issue_access_token
from tests.conftest import FrozenClock, RecordingRandomness
from tests.reference_validator import (
    JwksCache,
    TokenRejected,
    validate_access_token,
    validate_machine_access_token,
)
from tests.test_confidential_clients import basic, post_token
from tests.test_signing_keys import jwks_fetcher

pytestmark = pytest.mark.django_db

PROMPTLAB = "https://promptlab.sandcorp.co.kr/api"
OTHER = "https://other.sandcorp.co.kr/api"


@pytest.fixture
def resources(db: None) -> tuple[Resource, Resource]:
    made = []
    for url in (PROMPTLAB, OTHER):
        resource = Resource.objects.create(name=url, url=url)
        for name in ("smoke.submit", "admin"):
            Scope.objects.create(resource=resource, name=name, description=name)
        made.append(resource)
    return made[0], made[1]


@pytest.fixture
def both_keys(signing_key: SigningKey, rsa_signing_key: SigningKey) -> Iterator[None]:
    yield


def token_for(client: Client, resource: Resource) -> str:
    issued = create_machine_client("스모크", resource.url, ["smoke.submit"], actor="test")
    response = post_token(
        client,
        {"grant_type": "client_credentials"},
        basic(issued.client.client_id, issued.secret),
    )
    assert response.status_code == 200, response.content
    access_token: str = response.json()["access_token"]
    return access_token


def rsa_jwk(client: Client, kid: str) -> jwt.PyJWK:
    [jwk] = [
        key for key in client.get("/.well-known/jwks.json").json()["keys"] if key["kid"] == kid
    ]
    return jwt.PyJWK(jwk)


def test_a_new_resource_is_eddsa_and_so_is_its_machine_token(
    client: Client, resources: tuple[Resource, Resource], both_keys: None
) -> None:
    promptlab, _ = resources
    assert promptlab.machine_token_alg == EDDSA

    access_token = token_for(client, promptlab)

    assert jwt.get_unverified_header(access_token)["alg"] == "EdDSA"


def test_machine_token_of_an_rs256_resource_is_rs256_with_kid_and_verifies_against_the_jwks(
    client: Client,
    resources: tuple[Resource, Resource],
    both_keys: None,
    frozen_clock: FrozenClock,
) -> None:
    promptlab, _ = resources
    set_machine_token_alg(promptlab, RS256, actor="test")

    access_token = token_for(client, promptlab)

    header = jwt.get_unverified_header(access_token)
    assert header["alg"] == "RS256"
    assert header["typ"] == "JWT"
    rs_key = SigningKey.objects.get(algorithm=RS256)
    assert header["kid"] == rs_key.kid
    claims = jwt.decode(
        access_token,
        rsa_jwk(client, rs_key.kid).key,
        algorithms=["RS256"],
        audience=PROMPTLAB,
        issuer=settings.SITE_URL,
        options={"verify_exp": False},  # the clock is frozen at 2026, jwt reads the real one
    )
    assert claims["acct"] == MACHINE
    assert claims["sub"].startswith("client:")
    assert claims["exp"] - claims["iat"] == 600
    assert set(claims) == {"iss", "sub", "aud", "client_id", "scope", "iat", "exp", "jti", "acct"}


def test_the_jwks_lists_the_rsa_public_key(
    client: Client, both_keys: None, rsa_keygen: list[int]
) -> None:
    keys = client.get("/.well-known/jwks.json").json()["keys"]

    [rsa_entry] = [key for key in keys if key["kty"] == "RSA"]
    assert {k: rsa_entry[k] for k in ("alg", "use", "e")} == {
        "alg": "RS256",
        "use": "sig",
        "e": "AQAB",
    }
    assert rsa_entry["kid"] == SigningKey.objects.get(algorithm=RS256).kid
    assert "d" not in rsa_entry and "p" not in rsa_entry  # public half only
    assert [key["kty"] for key in keys].count("OKP") == 1
    assert rsa_keygen == [signing.RSA_KEY_BITS] and signing.RSA_KEY_BITS >= 3072


def test_resources_not_set_to_rs256_human_and_id_tokens_stay_eddsa(
    client: Client, resources: tuple[Resource, Resource], both_keys: None
) -> None:
    promptlab, other = resources
    set_machine_token_alg(promptlab, RS256, actor="test")

    assert jwt.get_unverified_header(token_for(client, other))["alg"] == "EdDSA"
    human = issue_access_token(sub="owner", audience=other.url, client_id="c", scopes=["admin"])
    assert jwt.get_unverified_header(human)["alg"] == "EdDSA"
    # a human token for the very resource that is RS256 for machines is still EdDSA
    human_there = issue_access_token(
        sub="owner", audience=promptlab.url, client_id="c", scopes=["admin"]
    )
    assert jwt.get_unverified_header(human_there)["alg"] == "EdDSA"


def test_discovery_still_lists_only_eddsa_for_id_tokens(client: Client, both_keys: None) -> None:
    body = client.get("/.well-known/openid-configuration").json()

    assert body["id_token_signing_alg_values_supported"] == ["EdDSA"]


def test_rs256_resource_without_an_active_rs256_key_fails_loudly_not_with_eddsa(
    client: Client,
    resources: tuple[Resource, Resource],
    signing_key: SigningKey,
    rsa_keygen: list[int],
) -> None:
    promptlab, _ = resources
    create_signing_key(RS256)
    set_machine_token_alg(promptlab, RS256, actor="test")
    SigningKey.objects.filter(algorithm=RS256).update(active=False)  # the key is gone later
    issued = create_machine_client("스모크", PROMPTLAB, ["smoke.submit"], actor="test")
    client.raise_request_exception = False

    response = post_token(
        client, {"grant_type": "client_credentials"}, basic(issued.client.client_id, issued.secret)
    )

    assert response.status_code == 500
    assert "access_token" not in response.content.decode()
    with pytest.raises(NoActiveSigningKey, match="RS256"):
        issue_access_token(
            sub="client:x", audience=PROMPTLAB, client_id="x", scopes=["a"], algorithm=RS256
        )


def test_eddsa_validators_skip_the_rsa_key_and_still_accept_eddsa_tokens(
    client: Client, both_keys: None, frozen_clock: FrozenClock
) -> None:
    token = issue_access_token(sub="owner", audience=PROMPTLAB, client_id="c", scopes=["admin"])
    cache = JwksCache(jwks_fetcher(client), frozen_clock)

    access = validate_access_token(
        token,
        jwks=cache,
        audience=PROMPTLAB,
        owner_sub="owner",
        required_scope="admin",
        clock=frozen_clock,
    )

    assert access.sub == "owner"
    assert {key["kty"] for key in client.get("/.well-known/jwks.json").json()["keys"]} == {
        "OKP",
        "RSA",
    }


def test_the_reference_validator_refuses_an_rs256_machine_token(
    client: Client, resources: tuple[Resource, Resource], both_keys: None, frozen_clock: FrozenClock
) -> None:
    promptlab, _ = resources
    set_machine_token_alg(promptlab, RS256, actor="test")
    access_token = token_for(client, promptlab)
    cache = JwksCache(jwks_fetcher(client), frozen_clock)

    with pytest.raises(TokenRejected):
        validate_machine_access_token(
            access_token,
            jwks=cache,
            audience=PROMPTLAB,
            machine_client_ids=frozenset(),
            required_scope="smoke.submit",
            clock=frozen_clock,
        )


def test_userinfo_ignores_an_rs256_kid(client: Client, both_keys: None) -> None:
    from services.oidc import UserinfoTokenRejected, verify_userinfo_token

    rs_kid = SigningKey.objects.get(algorithm=RS256).kid
    forged = jwt.encode({"sub": "x"}, "s" * 32, algorithm="HS256", headers={"kid": rs_kid})

    with pytest.raises(UserinfoTokenRejected):
        verify_userinfo_token(forged)


def test_one_active_key_per_algorithm(both_keys: None) -> None:
    with pytest.raises(ActiveSigningKeyExists):
        create_signing_key(RS256)
    with pytest.raises(ActiveSigningKeyExists):
        create_signing_key()

    assert SigningKey.objects.filter(active=True).count() == 2
    assert active_signing_key().kid != active_signing_key(RS256).kid


def test_rotating_one_algorithm_leaves_the_other_active(
    both_keys: None, frozen_clock: FrozenClock
) -> None:
    eddsa_before = active_signing_key().kid
    rsa_before = active_signing_key(RS256).kid
    frozen_clock.advance(60)

    new = rotate_signing_key(RS256)

    assert active_signing_key(RS256).kid == new.kid != rsa_before
    assert active_signing_key().kid == eddsa_before
    old = SigningKey.objects.get(kid=rsa_before)
    assert old.active is False and old.retired_at is not None
    kids = {key["kid"] for key in published_jwks()["keys"]}
    assert {rsa_before, new.kid, eddsa_before} <= kids  # the retired RSA key is still published
    frozen_clock.advance(601)
    assert rsa_before not in {key["kid"] for key in published_jwks()["keys"]}


def test_rotate_without_an_algorithm_is_still_eddsa(both_keys: None) -> None:
    rsa_before = active_signing_key(RS256).kid

    call_command("signing_keys", "rotate")

    assert active_signing_key(RS256).kid == rsa_before
    assert SigningKey.objects.filter(algorithm=EDDSA).count() == 2


def test_signing_keys_command_takes_an_algorithm(
    rsa_keygen: list[int], capsys: pytest.CaptureFixture[str], frozen_clock: FrozenClock
) -> None:
    call_command("signing_keys", "create")
    call_command("signing_keys", "create", "--algorithm", "RS256")
    call_command("signing_keys", "rotate", "--algorithm", "RS256")
    with pytest.raises(CommandError):
        call_command("signing_keys", "create", "--algorithm", "RS256")
    capsys.readouterr()

    call_command("signing_keys", "list")

    rows = [line.split() for line in capsys.readouterr().out.splitlines()[1:]]
    assert sorted(row[-1] for row in rows) == ["EdDSA", "RS256", "RS256"]
    assert sorted(row[1] for row in rows) == ["active", "active", "retired"]


def test_rsa_private_key_is_sealed_and_never_printed(
    rsa_keygen: list[int],
    capsys: pytest.CaptureFixture[str],
    _rsa_test_key: RSAPrivateKey,
) -> None:
    call_command("signing_keys", "create", "--algorithm", "RS256")
    call_command("signing_keys", "list")
    out = capsys.readouterr().out

    key = SigningKey.objects.get()
    with connection.cursor() as cursor:
        cursor.execute("SELECT private_key_sealed FROM oauth_signingkey")
        [(stored,)] = cursor.fetchall()
    assert stored.startswith("enc1:")
    assert "PRIVATE" not in out and "PRIVATE" not in stored
    assert (
        active_signing_key(RS256).private_key.private_numbers() == _rsa_test_key.private_numbers()
    )
    assert key.kid in out


def test_rsa_key_material_comes_from_the_key_generator_not_the_randomness_adapter(
    rsa_keygen: list[int], recording_randomness: RecordingRandomness
) -> None:
    create_signing_key(RS256)

    assert all(len(raw) != 32 for raw in recording_randomness.issued)  # no 32-byte seed


def test_set_machine_token_alg_validates_audits_and_the_command_lists_it(
    resources: tuple[Resource, Resource],
    rsa_signing_key: SigningKey,
    capsys: pytest.CaptureFixture[str],
) -> None:
    promptlab, _ = resources

    call_command("resources", "machine-token-alg", "--resource", PROMPTLAB, "--alg", "RS256")
    promptlab.refresh_from_db()
    assert promptlab.machine_token_alg == RS256
    event = AuditEvent.objects.get(kind="resource.machine_token_alg_changed")
    assert event.detail == {"resource": PROMPTLAB, "alg": "RS256", "previous": "EdDSA"}

    capsys.readouterr()
    call_command("resources", "list")
    listing = capsys.readouterr().out
    assert f"{PROMPTLAB}\tRS256" in listing
    assert f"{OTHER}\tEdDSA" in listing

    with pytest.raises(CommandError):
        call_command(
            "resources", "machine-token-alg", "--resource", "https://nope", "--alg", "RS256"
        )
    with pytest.raises(CommandError):
        call_command("resources", "machine-token-alg", "--resource", PROMPTLAB, "--alg", "HS256")


def test_rs256_cannot_be_chosen_while_there_is_no_active_rs256_key(
    resources: tuple[Resource, Resource], signing_key: SigningKey
) -> None:
    promptlab, _ = resources

    with pytest.raises(CommandError, match="signing_keys create --algorithm RS256") as raised:
        call_command("resources", "machine-token-alg", "--resource", PROMPTLAB, "--alg", "RS256")

    assert raised.value.returncode == 1
    promptlab.refresh_from_db()
    assert promptlab.machine_token_alg == EDDSA
    assert not AuditEvent.objects.filter(kind="resource.machine_token_alg_changed").exists()


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_algorithm_columns_migrate_back_and_forth_keeping_rows_and_other_tables() -> None:
    before = [("oauth", "0020_passkey_step_up")]
    try:
        executor = MigrationExecutor(connection)
        executor.migrate(before)
        apps = executor.loader.project_state(before).apps
        assert "algorithm" not in columns("oauth_signingkey")
        assert "machine_token_alg" not in columns("oauth_resource")
        apps.get_model("oauth", "Resource").objects.create(
            name="old", url="https://old.example/api"
        )
        apps.get_model("oauth", "SigningKey").objects.create(
            kid="old-kid",
            public_key="x",
            private_key_sealed="not-opened",
            created_at="2026-01-01T00:00:00Z",
            active=True,
        )
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())
    assert "algorithm" in columns("oauth_signingkey")
    assert "machine_token_alg" in columns("oauth_resource")
    assert SigningKey.objects.get(kid="old-kid").algorithm == EDDSA
    assert SigningKey.objects.get(kid="old-kid").active is True
    assert Resource.objects.get(url="https://old.example/api").machine_token_alg == EDDSA
    # two active keys of different algorithms fit after the migration, two of one do not
    SigningKey.objects.create(
        kid="rs",
        algorithm=RS256,
        public_key="n",
        private_key_sealed="x",
        created_at="2026-01-01T00:00:00Z",
        active=True,
    )
    with pytest.raises(IntegrityError), transaction.atomic():
        SigningKey.objects.create(
            kid="old-2",
            public_key="y",
            private_key_sealed="x",
            created_at="2026-01-01T00:00:00Z",
            active=True,
        )
    # rolling back drops the RS256 keys (nothing before this release reads one), keeps the rest
    try:
        executor = MigrationExecutor(connection)
        executor.migrate(before)
        old_keys = executor.loader.project_state(before).apps.get_model("oauth", "SigningKey")
        assert sorted(old_keys.objects.values_list("kid", flat=True)) == ["old-kid"]
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_going_back_to_0020_after_a_rotation_leaves_one_active_eddsa_key(
    rsa_keygen: list[int], frozen_clock: FrozenClock
) -> None:
    """Rolling the image back with an RS256 key active would make the old `active_signing_key`
    (no ordering) pick a row it cannot read; `migrate oauth 0020` drops those rows first."""
    create_signing_key()
    create_signing_key(RS256)
    frozen_clock.advance(60)
    newest = rotate_signing_key()
    before = [("oauth", "0020_passkey_step_up")]
    try:
        executor = MigrationExecutor(connection)
        executor.migrate(before)
        old_keys = executor.loader.project_state(before).apps.get_model("oauth", "SigningKey")
        assert [key.kid for key in old_keys.objects.filter(active=True)] == [newest.kid]
        assert old_keys.objects.count() == 2  # the retired EdDSA key stays
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())


def columns(table: str) -> set[str]:
    with connection.cursor() as cursor:
        return {
            column.name for column in connection.introspection.get_table_description(cursor, table)
        }
