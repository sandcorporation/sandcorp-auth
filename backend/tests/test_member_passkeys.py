"""Passkeys of members (#213, spec #210): a member who came in with a social login adds a passkey
in 「내 계정」 and later signs in with it — the same road as a social login's end (withdrawn
accounts refused, terms pending → `/terms`, the `next` rule), no account is ever made by it, and
the member's tokens carry `amr: ["pop"]`. The browser is `fake_authenticator`."""

import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from django.contrib.auth.models import User
from django.test import Client

from accounts.models import Passkey
from audit.models import AuditEvent
from oauth.models import AuthorizationCode, RefreshToken
from oauth.models import Client as OAuthClient
from services import audit
from services.withdrawal import withdraw_member
from tests.conftest import (
    authorize_query,
    exchange_code,
    make_member,
    obtain_authorization_code,
    refresh,
    use_https,
)
from tests.fake_authenticator import FakeAuthenticator
from tests.test_members import Proxy, members_proxy  # noqa: F401  (members_proxy: fixture)
from tests.test_oidc import oidc_tokens, unverified
from tests.test_owner_social import members_app  # noqa: F401  (fixture)
from tests.test_passkeys import (
    LOGIN_VERIFY,
    NAME,
    REGISTER,
    add_passkey,
    post_json,
    sign_in,
    sign_in_options,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def member_passkey(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> Passkey:
    """The member (a social session) with one passkey; the session is signed out again."""
    assert add_passkey(member_client, fake_authenticator).status_code == 200
    member_client.post("/logout")
    return Passkey.objects.get()


def sign_in_member(authenticator: FakeAuthenticator, next_url: str = "") -> tuple[Client, Any]:
    """A new browser signs in with the passkey (its old session is gone after a logout)."""
    browser = use_https(Client())
    return browser, sign_in(browser, authenticator, next_url)


# --- registering -----------------------------------------------------------------------------


def test_a_member_adds_a_passkey_in_my_account_and_it_is_listed(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    response = add_passkey(member_client, fake_authenticator)

    assert response.status_code == 200 and response.json() == {"redirect": "/account"}
    passkey = Passkey.objects.get()
    assert passkey.user_id == member.pk and passkey.name == NAME
    event = AuditEvent.objects.get(kind=audit.PASSKEY_ADDED)
    assert event.detail == {"passkey_id": passkey.pk} and event.actor == member.username
    page = member_client.get("/account").content.decode()
    assert NAME in page and "등록된 패스키가 없습니다." not in page
    assert re.search(r"<form[^>]*data-passkey-form data-passkey-ui hidden>", page)


def test_the_device_chooser_shows_the_email_never_the_username(
    member_client: Client, member: User
) -> None:
    started = post_json(member_client, REGISTER + "/options", {"name": NAME}).json()

    assert started["user"]["name"] == member.email == started["user"]["displayName"]
    assert member.username not in str(started)


def test_a_member_with_no_email_is_shown_as_a_sandcorp_account(
    client: Client, fake_authenticator: FakeAuthenticator
) -> None:
    nameless = make_member("kakao", "9001", email="", email_verified=False)
    client.force_login(nameless)

    started = post_json(client, REGISTER + "/options", {"name": NAME}).json()

    assert started["user"]["name"] == started["user"]["displayName"] == "Sandcorp 계정"
    assert nameless.username not in str(started)


# --- signing in ------------------------------------------------------------------------------


def test_the_member_signs_in_with_the_passkey_and_gets_member_tokens_with_amr_pop(
    member_passkey: Passkey,
    member: User,
    members_proxy: Proxy,  # noqa: F811
    members_app: OAuthClient,  # noqa: F811
    fake_authenticator: FakeAuthenticator,
) -> None:
    url = "/authorize?" + authorize_query(members_proxy[0], scope="openid email", resource=None)
    browser, done = sign_in_member(fake_authenticator, url)
    assert done.status_code == 200 and done.json() == {"redirect": url}

    tokens = oidc_tokens(browser, members_proxy, scope="openid email")

    access = unverified(tokens["access_token"])
    assert access["amr"] == ["pop"] and access["acct"] == "member"
    assert access["sub"] == member.username
    identity = unverified(tokens["id_token"])
    assert identity["amr"] == ["pop"] and identity["acct"] == "member"
    assert AuthorizationCode.objects.get().via_passkey is True
    assert RefreshToken.objects.get().via_passkey is True
    # A public app's login scope, refreshed once.
    code, verifier = obtain_authorization_code(browser, members_app, scope="login")
    response = exchange_code(browser, members_app, code, verifier)
    assert response.status_code == 200, response.content
    again = refresh(browser, members_app, response.json()["refresh_token"])
    assert again.status_code == 200
    assert unverified(again.json()["access_token"])["amr"] == ["pop"]
    event = AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_SUCCEEDED)
    assert event.actor == member.username and event.detail == {"passkey_id": member_passkey.pk}


def test_the_apps_step_up_switch_does_not_touch_a_members_passkey_tokens(
    member_passkey: Passkey,
    members_app: OAuthClient,  # noqa: F811
    fake_authenticator: FakeAuthenticator,
) -> None:
    """The switch is about the owner's step-up; a member's passkey sign-in still says `pop`,
    for a code asked for with the switch off and for a refresh after it was turned off."""
    browser, _ = sign_in_member(fake_authenticator)
    code, verifier = obtain_authorization_code(browser, members_app, scope="login")
    first = exchange_code(browser, members_app, code, verifier)
    OAuthClient.objects.filter(pk=members_app.pk).update(passkey_step_up=False)

    again = refresh(browser, members_app, first.json()["refresh_token"])
    assert again.status_code == 200, again.content
    assert unverified(again.json()["access_token"])["amr"] == ["pop"]
    code, verifier = obtain_authorization_code(browser, members_app, scope="login")
    response = exchange_code(browser, members_app, code, verifier)
    assert response.status_code == 200, response.content
    assert unverified(response.json()["access_token"])["amr"] == ["pop"]


def test_a_social_login_after_the_passkey_one_goes_back_to_no_amr_pop(
    member_passkey: Passkey,
    members_app: OAuthClient,  # noqa: F811
    fake_authenticator: FakeAuthenticator,
) -> None:
    browser, _ = sign_in_member(fake_authenticator)
    code, verifier = obtain_authorization_code(browser, members_app, scope="login")
    assert unverified(exchange_code(browser, members_app, code, verifier).json()["access_token"])[
        "amr"
    ] == ["pop"]
    # The same member signs in again by another road (a social login drops the passkey mark).
    social = use_https(Client())
    social.force_login(member_passkey.user)
    code, verifier = obtain_authorization_code(social, members_app, scope="login")
    claims = unverified(exchange_code(social, members_app, code, verifier).json()["access_token"])
    assert "amr" not in claims


def test_a_passkey_sign_in_makes_no_account(
    member_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    before = User.objects.count()
    stranger = FakeAuthenticator(fake_authenticator.rp_id, fake_authenticator.origin)
    stranger.user_handle = b"h" * 32
    browser = use_https(Client())

    credential = stranger.authenticate(sign_in_options(browser))
    done = post_json(browser, LOGIN_VERIFY, {"credential": credential})

    assert done.status_code == 400
    assert "_auth_user_id" not in browser.session
    assert User.objects.count() == before and Passkey.objects.count() == 1
    assert AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_FAILED).detail == {
        "reason": "unknown_credential"
    }


def test_the_member_lands_where_a_social_login_would(
    member_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    _, home = sign_in_member(fake_authenticator)
    assert home.json() == {"redirect": "/account"}
    _, loop = sign_in_member(fake_authenticator, "/login")
    assert loop.json() == {"redirect": "/account"}
    _, no_get = sign_in_member(fake_authenticator, "/logout")
    assert no_get.json() == {"redirect": "/account"}
    _, elsewhere = sign_in_member(fake_authenticator, "https://elsewhere.example/x")
    assert elsewhere.json() == {"redirect": "/account"}


def test_a_member_with_terms_pending_is_sent_to_the_terms_screen(
    fake_authenticator: FakeAuthenticator,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    pending = make_member("kakao", "9002", agreed=False)
    browser = use_https(Client())
    browser.force_login(pending)
    assert add_passkey(browser, fake_authenticator).status_code == 200
    browser.post("/logout")
    url = "/authorize?" + authorize_query(members_app, scope="login")

    _, done = sign_in_member(fake_authenticator, url)

    redirect = urlsplit(done.json()["redirect"])
    assert redirect.path == "/terms" and parse_qs(redirect.query)["next"] == [url]


def test_a_withdrawn_member_cannot_sign_in_with_the_passkey(
    member_passkey: Passkey, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    withdraw_member(member)

    browser, done = sign_in_member(fake_authenticator)

    assert done.status_code == 400
    assert "_auth_user_id" not in browser.session
    # The withdrawal deleted the passkey (#215): the credential is simply unknown now.
    assert not Passkey.objects.filter(pk=member_passkey.pk).exists()
    event = AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_FAILED)
    assert event.detail == {"reason": "unknown_credential"}


def test_a_deactivated_member_cannot_sign_in_with_the_passkey(
    member_passkey: Passkey, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    User.objects.filter(pk=member.pk).update(is_active=False)

    browser, done = sign_in_member(fake_authenticator)

    assert done.status_code == 400 and "_auth_user_id" not in browser.session


def test_an_app_that_does_not_take_members_still_refuses_the_member(
    member_passkey: Passkey,
    members_app: OAuthClient,  # noqa: F811
    fake_authenticator: FakeAuthenticator,
) -> None:
    """Like a member signed in by social: the sign-in works, the app's `/authorize` says no."""
    OAuthClient.objects.filter(pk=members_app.pk).update(allows_members=False)
    url = "/authorize?" + authorize_query(members_app, scope="login")
    browser, done = sign_in_member(fake_authenticator, url)
    assert done.status_code == 200

    response = browser.get(url)

    assert response.status_code == 302
    query = parse_qs(urlsplit(response["Location"]).query)
    assert "code" not in query and query["error"] == ["access_denied"]
    assert not AuthorizationCode.objects.exists()


def test_the_login_screen_of_a_members_app_has_a_hidden_passkey_button(
    client: Client,
    members_app: OAuthClient,  # noqa: F811
) -> None:
    next_url = "/authorize?" + authorize_query(members_app)
    page = client.get("/login?" + urlencode({"next": next_url})).content.decode()
    assert page.count("data-passkey-login") >= 1
    assert re.search(
        r"data-passkey-action data-passkey-ui hidden>.*<span>패스키로 로그인</span>", page, re.S
    )
