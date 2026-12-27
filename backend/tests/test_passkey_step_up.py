"""The per-app 「패스키로 step-up 대신」 switch (#212, spec #210): which apps a passkey session
of the owner opens, `via_passkey` on the codes and refresh tokens it gets, `amr: ["pop"]` in the
tokens, and the `/token` re-check once the switch is turned off."""

from urllib.parse import urlencode

import pytest
from django.conf import settings
from django.contrib.auth.models import User
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import Client

from oauth.models import AuthorizationCode, RefreshToken, SigningKey
from oauth.models import Client as OAuthClient
from services.confidential_clients import create_confidential_client
from tests.conftest import (
    OWNER_PASSWORD,
    OWNER_USERNAME,
    PORTFOLIO,
    FrozenClock,
    exchange_code,
    obtain_authorization_code,
    open_to_self_registered,
    refresh,
    totp_code,
    use_https,
)
from tests.fake_authenticator import FakeAuthenticator
from tests.test_oidc import Proxy, oidc_tokens, proxy, unverified  # noqa: F401  (proxy: fixture)
from tests.test_owner_social import (  # noqa: F401  (members_app: fixture)
    member_level_url,
    members_app,
)
from tests.test_passkeys import owner_passkey, passkey_buttons, sign_in  # noqa: F401

pytestmark = pytest.mark.django_db


@pytest.fixture
def passkey_owner(
    client: Client,
    owner_passkey: object,  # noqa: F811
    fake_authenticator: FakeAuthenticator,
) -> Client:
    """The owner signed in with the passkey only (no password + TOTP in this session)."""
    use_https(client)
    assert sign_in(client, fake_authenticator).status_code == 200
    return client


def switch(app: OAuthClient, on: bool) -> None:
    OAuthClient.objects.filter(pk=app.pk).update(passkey_step_up=on)


# --- the switch is on (the default): a passkey stands in for password + TOTP ---------------


def test_a_new_client_has_the_switch_on(members_app: OAuthClient) -> None:  # noqa: F811
    assert members_app.passkey_step_up is True
    issued = create_confidential_client("x", ["https://x.example/cb"], actor="test")
    assert issued.client.passkey_step_up is True


def test_a_passkey_owner_gets_an_owner_only_code_where_the_switch_is_on(
    passkey_owner: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    code, verifier = obtain_authorization_code(passkey_owner, members_app, scope="admin")
    issued = AuthorizationCode.objects.get()
    assert issued.via_passkey and not issued.via_social
    response = exchange_code(passkey_owner, members_app, code, verifier)
    assert response.status_code == 200, response.content
    tokens = response.json()
    claims = unverified(tokens["access_token"])
    assert claims["amr"] == ["pop"]
    assert claims["sub"] == OWNER_USERNAME
    assert "acct" not in claims
    assert claims["scope"] == "admin"
    assert RefreshToken.objects.get().via_passkey
    again = refresh(passkey_owner, members_app, tokens["refresh_token"])
    assert again.status_code == 200, again.content
    assert unverified(again.json()["access_token"])["amr"] == ["pop"]
    assert all(token.via_passkey for token in RefreshToken.objects.all())


def test_the_id_token_of_a_passkey_session_carries_pop(
    passkey_owner: Client,
    proxy: Proxy,  # noqa: F811
    signing_key: SigningKey,
) -> None:
    tokens = oidc_tokens(passkey_owner, proxy, scope="openid")
    assert unverified(tokens["id_token"])["amr"] == ["pop"]
    assert unverified(tokens["access_token"])["amr"] == ["pop"]


def test_password_totp_tokens_have_no_pop_and_no_via_passkey(
    logged_in_client: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    code, verifier = obtain_authorization_code(logged_in_client, members_app, scope="admin")
    assert not AuthorizationCode.objects.get().via_passkey
    response = exchange_code(logged_in_client, members_app, code, verifier)
    assert "amr" not in unverified(response.json()["access_token"])
    assert not RefreshToken.objects.get().via_passkey


def test_the_login_sends_a_passkey_owner_on_to_an_app_where_the_switch_is_on(
    passkey_owner: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    app_url = member_level_url(members_app, scope="admin")
    response = passkey_owner.get("/login?" + urlencode({"next": app_url}))
    assert response.status_code == 302
    assert response["Location"] == app_url


# --- the switch is off: password + TOTP again, and no way round ----------------------------


def test_the_authorize_of_an_app_with_the_switch_off_asks_for_password_totp(
    passkey_owner: Client,
    owner: User,
    members_app: OAuthClient,  # noqa: F811
    frozen_clock: FrozenClock,
) -> None:
    switch(members_app, False)
    app_url = member_level_url(members_app, scope="admin")
    to_login = "/login?" + urlencode({"next": app_url})
    for response in (
        passkey_owner.get(app_url),
        passkey_owner.post(app_url, {"decision": "allow"}),
    ):
        assert response.status_code == 302 and response["Location"] == to_login
    assert not AuthorizationCode.objects.exists()

    # The login does not send the owner back to `/authorize`: it shows the step-up screen,
    # password + TOTP only.
    page = passkey_owner.get(to_login)
    assert page.status_code == 200
    html = page.content.decode()
    assert 'data-slot="step-up"' in html and not passkey_buttons(html)

    frozen_clock.advance(30)
    response = passkey_owner.post(
        "/login", {"username": OWNER_USERNAME, "password": OWNER_PASSWORD, "next": app_url}
    )
    assert response.status_code == 302, response.content
    response = passkey_owner.post("/login/totp", {"code": totp_code(owner)})
    assert response.status_code == 302 and response["Location"] == app_url

    code, verifier = obtain_authorization_code(passkey_owner, members_app, scope="admin")
    assert not AuthorizationCode.objects.get().via_passkey
    response = exchange_code(passkey_owner, members_app, code, verifier)
    assert response.status_code == 200, response.content
    assert "amr" not in unverified(response.json()["access_token"])
    assert not RefreshToken.objects.get().via_passkey


def test_a_member_level_grant_from_a_passkey_session_where_the_switch_is_off_is_fed(
    passkey_owner: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    """The passkey does not count at this app, so the session is as weak as a social one:
    only what a member could get, marked like a social login."""
    switch(members_app, False)
    code, verifier = obtain_authorization_code(passkey_owner, members_app, scope="login")
    issued = AuthorizationCode.objects.get()
    assert issued.via_social and not issued.via_passkey
    response = exchange_code(passkey_owner, members_app, code, verifier)
    assert response.status_code == 200, response.content
    assert unverified(response.json()["access_token"])["amr"] == ["fed"]


def test_row_8_a_passkey_session_where_the_switch_is_off_steps_up_for_a_self_registered_app(
    passkey_owner: Client, dcr_client: OAuthClient
) -> None:
    open_to_self_registered(PORTFOLIO, "login")
    switch(dcr_client, False)
    url = member_level_url(dcr_client)
    response = passkey_owner.get(url)
    assert response.status_code == 302
    assert response["Location"] == "/login?" + urlencode({"next": url})
    assert not AuthorizationCode.objects.exists()


def test_the_admin_and_the_account_page_open_with_a_passkey_whatever_the_switches(
    passkey_owner: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    switch(members_app, False)
    assert passkey_owner.get("/" + settings.ADMIN_PATH).status_code == 200
    assert passkey_owner.get("/account").status_code == 200


# --- /token looks at the switch again ------------------------------------------------------


def test_a_passkey_code_is_refused_at_token_once_the_switch_is_off(
    passkey_owner: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    code, verifier = obtain_authorization_code(passkey_owner, members_app, scope="admin")
    switch(members_app, False)
    response = exchange_code(passkey_owner, members_app, code, verifier)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"


def test_a_passkey_refresh_token_is_refused_once_the_switch_is_off(
    passkey_owner: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    code, verifier = obtain_authorization_code(passkey_owner, members_app, scope="admin")
    tokens = exchange_code(passkey_owner, members_app, code, verifier).json()
    switch(members_app, False)
    response = refresh(passkey_owner, members_app, tokens["refresh_token"])
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"
    switch(members_app, True)  # switched back on, the same token works again
    assert refresh(passkey_owner, members_app, tokens["refresh_token"]).status_code == 200


def test_a_password_totp_refresh_token_does_not_care_about_the_switch(
    logged_in_client: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    code, verifier = obtain_authorization_code(logged_in_client, members_app, scope="admin")
    tokens = exchange_code(logged_in_client, members_app, code, verifier).json()
    switch(members_app, False)
    assert refresh(logged_in_client, members_app, tokens["refresh_token"]).status_code == 200


# --- the admin -----------------------------------------------------------------------------


def test_the_admin_shows_and_filters_the_switch(
    logged_in_client: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    base = f"/{settings.ADMIN_PATH}oauth/client/"
    change = logged_in_client.get(f"{base}{members_app.pk}/change/")
    assert change.status_code == 200
    assert b'name="passkey_step_up"' in change.content
    listing = logged_in_client.get(base + "?passkey_step_up__exact=1")
    assert listing.status_code == 200 and members_app.name.encode() in listing.content
    off = logged_in_client.get(base + "?passkey_step_up__exact=0")
    assert off.status_code == 200 and members_app.name.encode() not in off.content


# --- migration -----------------------------------------------------------------------------


def columns(table: str) -> set[str]:
    with connection.cursor() as cursor:
        return {
            column.name for column in connection.introspection.get_table_description(cursor, table)
        }


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_switch_and_via_passkey_columns_migrate_back_and_forth_keeping_existing_rows_on() -> (
    None
):
    before = [("oauth", "0019_drop_secret_fernet_columns")]
    try:
        executor = MigrationExecutor(connection)
        executor.migrate(before)
        assert "passkey_step_up" not in columns("oauth_client")
        assert "via_passkey" not in columns("oauth_authorizationcode")
        assert "via_passkey" not in columns("oauth_refreshtoken")
        old = executor.loader.project_state(before).apps.get_model("oauth", "Client")
        old.objects.create(
            name="old",
            client_id="old-app",
            kind="public",
            registered_via="dcr",
            redirect_uris=["https://old.example/cb"],
            created_at="2026-01-01T00:00:00Z",
        )
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())
    assert "passkey_step_up" in columns("oauth_client")
    assert "via_passkey" in columns("oauth_authorizationcode")
    assert "via_passkey" in columns("oauth_refreshtoken")
    assert OAuthClient.objects.get(client_id="old-app").passkey_step_up is True
