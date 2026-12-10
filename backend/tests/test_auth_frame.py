"""The frame of the authentication screens (#216, spec #210 「화면」): one masthead frame for login,
OTP, failure, consent and error screens, and a step-up that judges the session user."""

import re
from pathlib import Path

import pytest
from django.contrib.auth.models import User
from django.test import Client

from oauth.models import Client as OAuthClient
from oauth.models import SigningKey
from services.step_up import STRONG_AUTH_KEY
from tests.conftest import (
    OWNER_PASSWORD,
    OWNER_USERNAME,
    FrozenClock,
    authorize_query,
    use_https,
)
from tests.test_owner_social import member_level_url, members_app  # noqa: F401  (fixture)
from tests.test_passkey_step_up import passkey_owner, switch  # noqa: F401  (fixture)
from tests.test_passkeys import owner_passkey  # noqa: F401  (fixture)

pytestmark = pytest.mark.django_db

OWNER_EMAIL = "owner@example.com"
OWNER_NAME = "모래"
STATIC = Path(__file__).resolve().parent.parent / "static"


def weak_owner(client: Client, owner: User) -> Client:
    """The owner signed in, but without the password + TOTP mark (a social session would be)."""
    User.objects.filter(pk=owner.pk).update(email=OWNER_EMAIL, first_name=OWNER_NAME)
    session = client.session
    del session[STRONG_AUTH_KEY]
    session.save()
    return client


def account_line(html: str) -> str:
    found = re.search(r'data-slot="account-line"[^>]*>(.*?)</div>', html, re.S)
    assert found, "no account line"
    return re.sub(r"<[^>]+>", " ", found.group(1))


# --- step-up: no username field, the session user decides -------------------------------------


def test_step_up_form_has_no_username_field_and_shows_the_account_line(
    logged_in_client: Client, owner: User
) -> None:
    weak_owner(logged_in_client, owner)
    html = logged_in_client.get("/login?next=/account").content.decode()
    assert 'data-slot="step-up"' in html
    assert 'name="username"' not in html
    assert 'id="username"' not in html
    assert 'name="password"' in html
    line = account_line(html)
    assert OWNER_NAME in line and OWNER_EMAIL in line


def test_step_up_judges_the_session_user_whatever_name_is_posted(
    logged_in_client: Client, owner: User
) -> None:
    weak_owner(logged_in_client, owner)
    response = logged_in_client.post(
        "/login", {"username": "someone-else", "password": OWNER_PASSWORD, "next": "/account"}
    )
    assert response.status_code == 302
    assert response["Location"] == "/login/totp"


def test_step_up_wrong_password_fails_even_with_the_owner_name_posted(
    logged_in_client: Client, owner: User
) -> None:
    weak_owner(logged_in_client, owner)
    response = logged_in_client.post(
        "/login", {"username": OWNER_USERNAME, "password": "not the password", "next": "/account"}
    )
    assert response.status_code == 200
    html = response.content.decode()
    assert "아이디 또는 비밀번호가 맞지 않습니다." in html
    assert 'name="username"' not in html


def test_step_up_with_no_app_offers_the_passkey_first_named_for_confirming(
    logged_in_client: Client, owner: User
) -> None:
    weak_owner(logged_in_client, owner)
    html = logged_in_client.get("/login?next=/account").content.decode()
    assert "패스키로 확인" in html
    assert html.index("data-passkey-login") < html.index('name="password"')


def test_the_otp_step_shows_the_account_line_and_stays_a_second_step(
    logged_in_client: Client, owner: User, frozen_clock: FrozenClock
) -> None:
    User.objects.filter(pk=owner.pk).update(email=OWNER_EMAIL, first_name=OWNER_NAME)
    logged_in_client.post("/logout")
    frozen_clock.advance(30)
    response = logged_in_client.post(
        "/login", {"username": OWNER_USERNAME, "password": OWNER_PASSWORD}
    )
    assert response["Location"] == "/login/totp"
    html = logged_in_client.get("/login/totp").content.decode()
    line = account_line(html)
    assert OWNER_NAME in line and OWNER_EMAIL in line
    assert re.search(r'name="code"[^>]*autofocus', html)
    assert 'name="password"' not in html


def test_app_with_the_switch_off_says_it_asks_again_in_both_steps(
    passkey_owner: Client,  # noqa: F811
    members_app: OAuthClient,  # noqa: F811
    owner: User,
    frozen_clock: FrozenClock,
) -> None:
    User.objects.filter(pk=owner.pk).update(email=OWNER_EMAIL, first_name=OWNER_NAME)
    switch(members_app, False)
    url = member_level_url(members_app, scope="admin")
    html = passkey_owner.get("/login", {"next": url}).content.decode()
    assert f"{members_app.name} 앱은 비밀번호와 OTP를 한 번 더 확인합니다." in html
    assert "data-passkey-login" not in html  # a passkey would only come back here
    assert 'name="username"' not in html
    frozen_clock.advance(30)
    passkey_owner.post("/login", {"password": OWNER_PASSWORD, "next": url})
    otp = passkey_owner.get("/login/totp").content.decode()
    assert members_app.name in otp and OWNER_EMAIL in account_line(otp)


# --- one frame --------------------------------------------------------------------------------


def screens(
    logged_in_client: Client, dcr_client: OAuthClient, signing_key: SigningKey
) -> dict[str, str]:
    """name → rendered HTML of screens that share the frame."""
    out: dict[str, str] = {}
    use_https(logged_in_client)
    consent = logged_in_client.get("/authorize?" + authorize_query(dcr_client))
    assert consent.status_code == 200
    out["consent"] = consent.content.decode()
    out["home"] = logged_in_client.get("/").content.decode()
    out["not_found"] = logged_in_client.get("/no-such-page").content.decode()
    out["method_not_allowed"] = logged_in_client.get(
        "/logout", HTTP_ACCEPT="text/html"
    ).content.decode()
    logged_in_client.post("/logout")
    out["login"] = logged_in_client.get("/login").content.decode()
    failed = logged_in_client.get("/login/kakao/callback", {"error": "access_denied"})
    out["social_failed"] = failed.content.decode()
    return out


def test_every_frame_screen_has_the_masthead_with_the_mark_and_one_heading(
    logged_in_client: Client, dcr_client: OAuthClient, signing_key: SigningKey
) -> None:
    pages = screens(logged_in_client, dcr_client, signing_key)
    assert set(pages) >= {"consent", "login", "social_failed", "not_found", "home"}
    for name, html in pages.items():
        assert html.count('class="sc-masthead"') == 1, name
        assert html.count("sc-brand") == 1, name
        assert "design/mark.svg" in html and "design/mark-dark.svg" in html, name
        assert html.count("<h1") == 1, name
        assert "auth-card" not in html, name


def test_frame_screens_have_no_inline_script_or_event_handler(
    logged_in_client: Client, dcr_client: OAuthClient, signing_key: SigningKey
) -> None:
    for name, html in screens(logged_in_client, dcr_client, signing_key).items():
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), name
        assert not re.search(r"\son[a-z]+\s*=", html), name


def test_the_login_screen_names_the_app_and_lists_the_passkey_before_social(
    client: Client, dcr_client: OAuthClient, fake_providers: object
) -> None:
    OAuthClient.objects.filter(pk=dcr_client.pk).update(allows_members=True)
    url = "/authorize?" + authorize_query(dcr_client, scope="login")
    html = client.get("/login", {"next": url}).content.decode()
    assert 'data-slot="login-app"' in html
    assert html.index("data-passkey-login") < html.index('data-slot="social-login"')
    assert "sc-masthead-meta" not in html  # nothing on the right before signing in


def test_the_app_css_does_not_restyle_design_system_parts() -> None:
    """Rules in `auth.css` are for what the design system lacks: `auth-` classes, tokens only."""
    css = re.sub(r"/\*.*?\*/", "", (STATIC / "auth.css").read_text(), flags=re.S)
    selectors = [s for chunk in re.findall(r"([^{}]+)\{", css) for s in chunk.split(",")]
    assert selectors
    for selector in selectors:
        assert ".sc-" not in selector, selector
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(", css)
