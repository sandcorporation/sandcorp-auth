"""Passkeys of the owner (#211, spec #210): registering one in 「내 계정」, signing in with it
(the admin opens with no password + TOTP), what the session remembers about it, and what a bad
answer does. The browser is `fake_authenticator`, which signs real WebAuthn responses."""

import re
from typing import Any

import pytest
from django.conf import settings
from django.contrib.auth.models import User
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import Client

from accounts.models import Passkey
from audit.models import AuditEvent
from services import audit
from services.owner import reset_owner_totp
from services.step_up import PASSKEY_AUTH_KEY, STRONG_AUTH_KEY
from tests.conftest import (
    OWNER_PASSWORD,
    OWNER_USERNAME,
    FakeProviders,
    FrozenClock,
    totp_code,
    use_https,
)
from tests.fake_authenticator import FakeAuthenticator
from tests.test_owner_social import (  # noqa: F401  (members_app, social_owner: fixtures)
    OWNER_KAKAO_ID,
    link_owner_kakao,
    member_level_url,
    members_app,
    social_owner,
)
from tests.test_social_login import kakao_login, kakao_user

pytestmark = pytest.mark.django_db

ADMIN = "/" + settings.ADMIN_PATH
NAME = "내 노트북"
REGISTER = "/account/passkeys"
LOGIN_OPTIONS = "/login/passkey/options"
LOGIN_VERIFY = "/login/passkey/verify"


def post_json(client: Client, url: str, body: dict[str, Any]) -> Any:
    return client.post(url, body, content_type="application/json")


def add_passkey(client: Client, authenticator: FakeAuthenticator, name: str = NAME) -> Any:
    """「패스키 추가」: name → options → the device answers → finish. The finish response."""
    started = post_json(client, REGISTER + "/options", {"name": name})
    assert started.status_code == 200, started.content
    credential = authenticator.register(started.json())
    return post_json(client, REGISTER, {"credential": credential})


def sign_in_options(client: Client) -> dict[str, Any]:
    response = post_json(client, LOGIN_OPTIONS, {})
    assert response.status_code == 200, response.content
    options: dict[str, Any] = response.json()
    return options


def sign_in(client: Client, authenticator: FakeAuthenticator, next_url: str = "") -> Any:
    credential = authenticator.authenticate(sign_in_options(client))
    return post_json(client, LOGIN_VERIFY, {"credential": credential, "next": next_url})


@pytest.fixture
def owner_passkey(logged_in_client: Client, fake_authenticator: FakeAuthenticator) -> Passkey:
    """The owner (password + TOTP session) with one passkey; the session is signed out again."""
    assert add_passkey(logged_in_client, fake_authenticator).status_code == 200
    logged_in_client.post("/logout")
    return Passkey.objects.get()


def password_totp_sign_in(client: Client, owner: User, frozen_clock: FrozenClock) -> None:
    """The password + TOTP login again (the earlier code's time step is used up)."""
    frozen_clock.advance(30)
    client.post("/login", {"username": OWNER_USERNAME, "password": OWNER_PASSWORD})
    client.post("/login/totp", {"code": totp_code(owner)})


# --- registering -----------------------------------------------------------------------------


def test_the_owner_adds_a_passkey_and_it_is_listed_with_its_name_and_date(
    logged_in_client: Client, owner: User, fake_authenticator: FakeAuthenticator
) -> None:
    started = post_json(logged_in_client, REGISTER + "/options", {"name": f"  {NAME} "})
    options = started.json()
    assert options["rp"] == {"name": "Sandcorp", "id": settings.WEBAUTHN_RP_ID}
    assert options["user"]["displayName"] == "Sandcorp 계정"  # no email: never the username
    assert options["user"]["name"] == "Sandcorp 계정"
    assert options["authenticatorSelection"]["residentKey"] == "required"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert options["attestation"] == "none"
    assert [p["alg"] for p in options["pubKeyCredParams"]] == [-7, -257]

    credential = fake_authenticator.register(options)
    done = post_json(logged_in_client, REGISTER, {"credential": credential})

    assert done.status_code == 200 and done.json() == {"redirect": "/account"}
    passkey = Passkey.objects.get()
    assert (passkey.user, passkey.name) == (owner, NAME)
    assert bytes(passkey.credential_id) == fake_authenticator.credential_id
    assert len(bytes(passkey.user_handle)) == 32 and bytes(
        passkey.user_handle
    ) != owner.pk.to_bytes(4)
    assert passkey.transports == ["internal"] and passkey.last_used_at is None
    event = AuditEvent.objects.get(kind=audit.PASSKEY_ADDED)
    assert event.detail == {"passkey_id": passkey.pk} and event.actor == OWNER_USERNAME

    page = logged_in_client.get("/account").content.decode()
    assert NAME in page and "등록 2026-01-01" in " ".join(re.sub(r"<[^>]+>", " ", page).split())
    assert "등록된 패스키가 없습니다." not in page


def test_the_account_page_without_passkeys_says_so(logged_in_client: Client) -> None:
    assert "등록된 패스키가 없습니다." in logged_in_client.get("/account").content.decode()


def test_a_second_passkey_inherits_the_accounts_user_handle_and_excludes_the_first(
    logged_in_client: Client,
    fake_authenticator: FakeAuthenticator,
    owner_passkey: Passkey,
    frozen_clock: FrozenClock,
) -> None:
    password_totp_sign_in(logged_in_client, owner_passkey.user, frozen_clock)
    started = post_json(logged_in_client, REGISTER + "/options", {"name": "휴대폰"}).json()
    assert started["excludeCredentials"] == [{"id": fake_authenticator.id, "type": "public-key"}]
    other = FakeAuthenticator(settings.WEBAUTHN_RP_ID, settings.WEBAUTHN_ORIGIN)
    done = post_json(logged_in_client, REGISTER, {"credential": other.register(started)})
    assert done.status_code == 200
    handles = {bytes(p.user_handle) for p in Passkey.objects.all()}
    assert handles == {bytes(owner_passkey.user_handle)}


@pytest.mark.parametrize("name", ["", "   ", "가" * 51])
def test_a_bad_name_is_refused_before_the_device_is_asked(
    logged_in_client: Client, name: str
) -> None:
    response = post_json(logged_in_client, REGISTER + "/options", {"name": name})
    assert response.status_code == 400 and "이름" in response.json()["error"]


def test_a_registration_answer_is_good_once_and_only_for_its_challenge(
    logged_in_client: Client, fake_authenticator: FakeAuthenticator, frozen_clock: FrozenClock
) -> None:
    options = post_json(logged_in_client, REGISTER + "/options", {"name": NAME}).json()
    wrong_origin = fake_authenticator.register(options, origin="https://evil.example")
    assert post_json(logged_in_client, REGISTER, {"credential": wrong_origin}).status_code == 400
    # The pending challenge was spent by that try, even though it failed.
    good = fake_authenticator.register(options)
    assert post_json(logged_in_client, REGISTER, {"credential": good}).status_code == 400
    assert not Passkey.objects.exists()

    options = post_json(logged_in_client, REGISTER + "/options", {"name": NAME}).json()
    frozen_clock.advance(301)
    late = fake_authenticator.register(options)
    assert post_json(logged_in_client, REGISTER, {"credential": late}).status_code == 400
    assert not Passkey.objects.exists()


def test_registration_needs_user_verification(
    logged_in_client: Client, fake_authenticator: FakeAuthenticator
) -> None:
    options = post_json(logged_in_client, REGISTER + "/options", {"name": NAME}).json()
    credential = fake_authenticator.register(options, uv=False)
    assert post_json(logged_in_client, REGISTER, {"credential": credential}).status_code == 400
    assert not Passkey.objects.exists()


def test_the_social_session_of_the_owner_must_step_up_before_adding_a_passkey(
    social_owner: Client,  # noqa: F811
) -> None:
    started = post_json(social_owner, REGISTER + "/options", {"name": NAME})
    assert started.status_code == 403
    assert started.json()["redirect"].startswith("/login?")
    assert post_json(social_owner, REGISTER, {"credential": {}}).status_code == 403
    assert not Passkey.objects.exists()


def test_adding_a_passkey_needs_a_signed_in_account(client: Client) -> None:
    assert client.post(REGISTER + "/options", {"name": NAME}).status_code == 302
    assert not Passkey.objects.exists()


# --- signing in ------------------------------------------------------------------------------


def test_a_passkey_sign_in_opens_the_admin_with_no_password_and_totp(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    options = sign_in_options(client)
    assert options["rpId"] == settings.WEBAUTHN_RP_ID
    assert options["userVerification"] == "required" and not options.get("allowCredentials")

    credential = fake_authenticator.authenticate(options)
    done = post_json(client, LOGIN_VERIFY, {"credential": credential, "next": ADMIN + "x/"})

    assert done.status_code == 200 and done.json() == {"redirect": ADMIN + "x/"}
    assert client.get(ADMIN).status_code == 200  # not sent to the password + TOTP screen
    event = AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_SUCCEEDED)
    assert event.detail == {"passkey_id": owner_passkey.pk} and event.actor == OWNER_USERNAME
    owner_passkey.refresh_from_db()
    assert owner_passkey.sign_count == 1 and owner_passkey.last_used_at is not None
    assert not AuditEvent.objects.filter(kind=audit.LOGIN_PASSKEY_FAILED).exists()


def test_a_passkey_sign_in_without_next_lands_on_my_account(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    assert sign_in(client, fake_authenticator).json() == {"redirect": "/account"}
    assert client.get("/account").status_code == 200


def test_a_next_that_get_cannot_open_lands_on_my_account(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    assert sign_in(client, fake_authenticator, "/logout").json() == {"redirect": "/account"}


def test_a_passkey_session_marks_passkey_and_no_password_totp(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    sign_in(client, fake_authenticator)
    session = client.session
    assert PASSKEY_AUTH_KEY in session and STRONG_AUTH_KEY not in session


def test_password_totp_sign_in_drops_the_passkey_mark(
    client: Client,
    owner_passkey: Passkey,
    fake_authenticator: FakeAuthenticator,
    frozen_clock: FrozenClock,
) -> None:
    sign_in(client, fake_authenticator)
    assert PASSKEY_AUTH_KEY in client.session
    # The same session now does a password + TOTP step: the passkey mark goes.
    password_totp_sign_in(client, owner_passkey.user, frozen_clock)
    session = client.session
    assert STRONG_AUTH_KEY in session and PASSKEY_AUTH_KEY not in session


def test_a_social_login_drops_the_passkey_mark(
    owner_passkey: Passkey, fake_providers: FakeProviders
) -> None:
    link_owner_kakao(owner_passkey.user)
    browser = use_https(Client())
    session = browser.session  # a mark left in the session before the login (defence in depth)
    session[PASSKEY_AUTH_KEY] = 1767225600
    session.save()
    response = kakao_login(browser, fake_providers, "/account", kakao_user(OWNER_KAKAO_ID))
    assert response.status_code == 302
    assert "_auth_user_id" in browser.session
    assert PASSKEY_AUTH_KEY not in browser.session and STRONG_AUTH_KEY not in browser.session


# --- bad answers -----------------------------------------------------------------------------


def refused(response: Any, client: Client) -> None:
    assert response.status_code == 400
    assert response.json() == {"error": "패스키를 확인하지 못했습니다. 다시 시도하세요."}
    assert "_auth_user_id" not in client.session


@pytest.mark.parametrize(
    ("reason", "tweak"),
    [
        ("wrong_origin", {"origin": "https://evil.example"}),
        ("wrong_rp_id", {"rp_id": "evil.example"}),
        ("wrong_challenge", {"challenge": "AAAA"}),
        ("no_user_verification", {"uv": False}),
        ("wrong_user_handle", {"user_handle": b"someone else"}),
        ("no_user_handle", {"user_handle": b""}),
        ("sign_count_went_back", {"sign_count": 0}),
    ],
)
def test_a_bad_answer_does_not_sign_in_and_is_audited(
    client: Client,
    owner_passkey: Passkey,
    fake_authenticator: FakeAuthenticator,
    reason: str,
    tweak: dict[str, Any],
) -> None:
    if reason == "sign_count_went_back":
        Passkey.objects.update(sign_count=5)  # a counter that was already beyond the answer
    credential = fake_authenticator.authenticate(sign_in_options(client), **tweak)
    response = post_json(client, LOGIN_VERIFY, {"credential": credential})
    refused(response, client)
    event = AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_FAILED)
    assert event.detail["passkey_id"] == owner_passkey.pk
    assert not AuditEvent.objects.filter(kind=audit.LOGIN_PASSKEY_SUCCEEDED).exists()


def test_an_unknown_credential_does_not_sign_in(client: Client) -> None:
    stranger = FakeAuthenticator(settings.WEBAUTHN_RP_ID, settings.WEBAUTHN_ORIGIN)
    stranger.user_handle = b"x" * 32
    refused(sign_in(client, stranger), client)
    assert AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_FAILED).detail == {
        "reason": "unknown_credential"
    }


def test_a_challenge_is_good_for_one_answer(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    options = sign_in_options(client)
    credential = fake_authenticator.authenticate(options)
    assert post_json(client, LOGIN_VERIFY, {"credential": credential}).status_code == 200
    client.post("/logout")
    again = fake_authenticator.authenticate(options, sign_count=9)
    refused(post_json(client, LOGIN_VERIFY, {"credential": again}), client)


def test_a_challenge_older_than_five_minutes_is_refused(
    client: Client,
    owner_passkey: Passkey,
    fake_authenticator: FakeAuthenticator,
    frozen_clock: FrozenClock,
) -> None:
    options = sign_in_options(client)
    frozen_clock.advance(301)
    credential = fake_authenticator.authenticate(options)
    refused(post_json(client, LOGIN_VERIFY, {"credential": credential}), client)
    assert AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_FAILED).detail == {
        "reason": "pending_expired"
    }


def test_an_answer_with_no_challenge_asked_is_refused(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    options = {"challenge": "AAAA"}
    credential = fake_authenticator.authenticate(options)
    refused(post_json(client, LOGIN_VERIFY, {"credential": credential}), client)


@pytest.mark.parametrize("body", [{}, {"credential": "x"}, {"credential": {"id": 1}}])
def test_a_malformed_answer_is_refused(client: Client, owner_passkey: Passkey, body: Any) -> None:
    sign_in_options(client)
    refused(post_json(client, LOGIN_VERIFY, body), client)


def test_failed_passkey_answers_count_in_the_login_rule(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    for _ in range(5):
        credential = fake_authenticator.authenticate(
            sign_in_options(client), origin="https://x.example"
        )
        assert post_json(client, LOGIN_VERIFY, {"credential": credential}).status_code == 400
    credential = fake_authenticator.authenticate(sign_in_options(client))
    blocked = post_json(client, LOGIN_VERIFY, {"credential": credential})
    assert blocked.status_code == 429 and "너무 많습니다" in blocked.json()["error"]
    assert "_auth_user_id" not in client.session
    assert AuditEvent.objects.filter(kind=audit.LOGIN_LOCKED).exists()


def test_a_deactivated_account_does_not_sign_in(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    User.objects.filter(pk=owner_passkey.user_id).update(is_active=False)
    refused(sign_in(client, fake_authenticator), client)
    assert (
        AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_FAILED).detail["reason"]
        == "account_inactive"
    )


def test_a_passkey_does_not_make_an_account(
    client: Client, fake_authenticator: FakeAuthenticator
) -> None:
    before = User.objects.count()
    refused(sign_in(client, fake_authenticator), client)
    assert User.objects.count() == before


def test_an_owner_before_totp_enrollment_is_told_to_enroll_not_signed_in(
    client: Client, owner_passkey: Passkey, fake_authenticator: FakeAuthenticator
) -> None:
    reset_owner_totp()  # `owner reset-totp`
    done = sign_in(client, fake_authenticator)
    assert done.status_code == 200 and done.json()["redirect"].startswith("/login")
    assert "_auth_user_id" not in client.session


# --- the screens -----------------------------------------------------------------------------


def passkey_buttons(html: str) -> list[str]:
    return re.findall(r"<button[^>]*data-passkey-action[^>]*>", html)


def test_the_login_screens_passkey_buttons_start_hidden_and_only_the_script_shows_them(
    client: Client,
) -> None:
    page = client.get("/login").content.decode()
    buttons = passkey_buttons(page)
    assert buttons and all(" hidden" in b for b in buttons)
    assert "패스키로 로그인" in page and "이 브라우저에서는 패스키를 쓸 수 없습니다." in page
    assert '<script src="/static/passkey.js" defer></script>' in page
    assert not re.search(r"<script(?![^>]*\bsrc=)", page)  # no inline script


def test_the_account_page_passkey_controls_start_hidden(logged_in_client: Client) -> None:
    page = logged_in_client.get("/account").content.decode()
    assert len(passkey_buttons(page)) == 1 and "패스키 추가" in page
    # The add form is what starts hidden; the script shows it where passkeys work.
    assert re.search(r"<form[^>]*data-passkey-form data-passkey-ui hidden>", page)
    assert re.search(r'<input class="sc-input" type="text" id="passkey-name"', page)
    assert not re.search(r"<script(?![^>]*\bsrc=)", page)


def test_the_step_up_screen_offers_the_passkey_and_the_owner_form(
    social_owner: Client,  # noqa: F811
) -> None:
    page = social_owner.get("/login?next=/account").content.decode()
    assert 'data-slot="step-up"' in page and passkey_buttons(page)


# --- migration -------------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_the_passkey_table_migrates_back_and_forth() -> None:
    table = Passkey._meta.db_table
    executor = MigrationExecutor(connection)
    try:
        executor.migrate([("accounts", "0011_drop_totp_secret_fernet_column")])
        assert table not in connection.introspection.table_names()
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate(executor.loader.graph.leaf_nodes())
    assert table in connection.introspection.table_names()


# --- review fixes (#218) -------------------------------------------------------------------------


def test_a_name_keeps_the_spaces_inside_and_loses_only_the_outer_ones(
    logged_in_client: Client, fake_authenticator: FakeAuthenticator
) -> None:
    assert add_passkey(logged_in_client, fake_authenticator, "  내   노트북 \t").status_code == 200
    assert Passkey.objects.get().name == "내   노트북"


def test_the_step_up_confirmation_takes_only_the_session_users_own_passkey(
    social_owner: Client,  # noqa: F811
    member: User,
    fake_authenticator: FakeAuthenticator,
) -> None:
    other = use_https(Client())
    other.force_login(member)
    assert add_passkey(other, fake_authenticator).status_code == 200
    owner_id = social_owner.session["_auth_user_id"]

    response = sign_in(social_owner, fake_authenticator, "/account")

    assert response.status_code == 400
    assert response.json() == {"error": "패스키를 확인하지 못했습니다. 다시 시도하세요."}
    assert social_owner.session["_auth_user_id"] == owner_id
    assert PASSKEY_AUTH_KEY not in social_owner.session
    assert AuditEvent.objects.filter(kind=audit.LOGIN_PASSKEY_FAILED).count() == 1
    assert not AuditEvent.objects.filter(kind=audit.LOGIN_PASSKEY_SUCCEEDED).exists()


def test_an_ended_session_gets_the_login_redirect_not_json_at_every_adding_step(
    client: Client,
) -> None:
    for url in (REGISTER + "/options", REGISTER):
        response = post_json(client, url, {})
        assert response.status_code == 302 and response["Location"].startswith("/login")
