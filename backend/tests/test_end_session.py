"""앱에서 로그아웃하면 인증 서버 세션도 끝내기 (#225, OIDC RP-Initiated Logout 1.0).

대조 표(PR 본문)의 행은 `person` 픽스처의 갈래와 로그인 중간 상태 시험, 열은 힌트 종류다. 같은
갈래를 타는 칸은 parametrize 로 묶었다. 끝나는 것은 인증 서버의 브라우저 세션뿐이다."""

import re
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from django.contrib.auth.models import User
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import Client

from accounts.passkey_views import LOGIN_PENDING_KEY
from accounts.session import NEXT_KEY, PENDING_APP_KEY
from accounts.social_views import PENDING_SIGNUP_KEY, PENDING_SOCIAL_KEY
from adapters.clock import get_clock
from audit.models import AuditEvent
from core.observability import FILTERED, _scrub_query
from oauth.models import Client as OAuthClient
from oauth.models import Consent, SigningKey
from oauth.server import authorization_server_metadata
from services.oidc import issue_id_token
from services.post_logout_uris import set_post_logout_redirect_uris
from services.signing import active_signing_key, rotate_signing_key
from services.step_up import PASSKEY_AUTH_KEY, STRONG_AUTH_KEY
from tests.conftest import (
    OWNER_PASSWORD,
    OWNER_USERNAME,
    FrozenClock,
    a_site_resource,
    authorize_query,
    make_member,
    obtain_tokens,
    refresh,
    unlinked_confidential_client,
    unlinked_public_client,
    use_https,
)

if TYPE_CHECKING:
    from django.test.client import _MonkeyPatchedWSGIResponse as TestResponse

pytestmark = pytest.mark.django_db

BACK = "https://app.example.com/signed-out"
APP_CALLBACK = "https://app.example.com/callback"
ADMIN_CLIENTS = "/" + settings.ADMIN_PATH + "oauth/client/"
FLOW_KEYS = [NEXT_KEY, PENDING_APP_KEY, PENDING_SOCIAL_KEY, PENDING_SIGNUP_KEY, LOGIN_PENDING_KEY]


@pytest.fixture
def app(signing_key: SigningKey) -> OAuthClient:
    """A confidential app with one registered address to come back to."""
    issued = unlinked_confidential_client("앱", [APP_CALLBACK], actor="test")
    set_post_logout_redirect_uris(issued.client, [BACK], actor="test")
    issued.client.refresh_from_db()
    return issued.client


@pytest.fixture
def other_app(signing_key: SigningKey) -> OAuthClient:
    issued = unlinked_confidential_client("다른 앱", ["https://other.example.com/cb"], actor="test")
    return issued.client


@pytest.fixture(
    params=["owner_totp", "owner_social", "owner_passkey", "member_social", "member_passkey"]
)
def person(
    request: pytest.FixtureRequest,
    client: Client,
    frozen_clock: FrozenClock,
    signing_key: SigningKey,
) -> User:
    """Who is signed in on `client`: 대표 비밀번호+TOTP·소셜·패스키, 일반 회원 소셜·패스키.
    A social session carries no password or passkey mark."""
    kind: str = request.param
    if kind.startswith("owner"):
        who: User = request.getfixturevalue("owner")
        request.getfixturevalue("logged_in_client")
    else:
        who = make_member()
        client.force_login(who)
    session = client.session
    session.pop(STRONG_AUTH_KEY, None)
    session.pop(PASSKEY_AUTH_KEY, None)
    if kind.endswith("totp"):
        session[STRONG_AUTH_KEY] = int(get_clock().now().timestamp())
    elif kind.endswith("passkey"):
        session[PASSKEY_AUTH_KEY] = int(get_clock().now().timestamp())
    session.save()
    return who


def hint_for(user: User, app: OAuthClient, **claims: object) -> str:
    """An ID token this server issued to `app` for `user` now. A claim given here replaces
    the issued one (None removes it); the result is signed with the active key again."""
    token = issue_id_token(
        user=user,
        client_id=app.client_id,
        scopes=["openid"],
        auth_time=get_clock().now(),
        nonce=None,
    )
    if not claims:
        return token
    body = jwt.decode(token, options={"verify_signature": False})
    for name, value in claims.items():
        if value is None:
            body.pop(name, None)
        else:
            body[name] = value
    key = active_signing_key()
    return jwt.encode(body, key.private_key, algorithm="EdDSA", headers={"kid": key.kid})


def end_session(client: Client, **params: str | None) -> TestResponse:
    query = urlencode({k: v for k, v in params.items() if v is not None})
    return client.get("/end-session" + (f"?{query}" if query else ""))


def signed_in(client: Client) -> bool:
    return "_auth_user_id" in client.session


def flow_keys_left(client: Client) -> list[str]:
    return [key for key in list(client.session.keys()) if key.startswith("accounts.")]


def location(response: TestResponse) -> str:
    assert response.status_code in (302, 303), response.content
    return str(response["Location"])


def asks(response: TestResponse) -> bool:
    return response.status_code == 200 and 'name="confirm"' in response.content.decode()


def logouts() -> list[AuditEvent]:
    return list(AuditEvent.objects.filter(kind="logout"))


# --- 맞는 힌트: 묻지 않고 끝낸다 ---


def test_a_good_hint_ends_the_session_without_asking(
    person: User, client: Client, app: OAuthClient
) -> None:
    response = end_session(
        client,
        id_token_hint=hint_for(person, app),
        client_id=app.client_id,
        post_logout_redirect_uri=BACK,
        state="abc",
    )

    assert location(response) == f"{BACK}?state=abc"
    assert not signed_in(client)
    (event,) = logouts()
    assert (event.actor, event.client_id) == (person.get_username(), app.client_id)


def test_an_expired_hint_is_accepted(
    person: User, client: Client, app: OAuthClient, frozen_clock: FrozenClock
) -> None:
    hint = hint_for(person, app)
    frozen_clock.advance(settings.ACCESS_TOKEN_LIFETIME.total_seconds() + 60)

    response = end_session(client, id_token_hint=hint, client_id=app.client_id)

    assert location(response) == "/login"
    assert not signed_in(client)


def test_the_hint_alone_names_the_app_when_client_id_is_left_out(
    member_client: Client, member: User, app: OAuthClient
) -> None:
    response = end_session(
        member_client, id_token_hint=hint_for(member, app), post_logout_redirect_uri=BACK
    )

    assert location(response) == BACK
    assert logouts()[0].client_id == app.client_id


# --- 힌트 없음·못 믿을 힌트·다른 사람의 힌트: GET 만으로는 끝나지 않는다 ---


def forged(user: User, app: OAuthClient) -> str:
    return jwt.encode(
        {
            "iss": settings.SITE_URL,
            "sub": user.get_username(),
            "aud": app.client_id,
            "exp": 4102444800,
            "iat": 1,
            "auth_time": 1,
        },
        Ed25519PrivateKey.generate(),
        algorithm="EdDSA",
        headers={"kid": active_signing_key().kid},
    )


UNTRUSTED: dict[str, Callable[[User, OAuthClient], str]] = {
    "wrong key": forged,
    "other issuer": lambda u, a: hint_for(u, a, iss="https://elsewhere.example"),
    "access token": lambda u, a: hint_for(u, a, scope="login"),
    "no auth_time": lambda u, a: hint_for(u, a, auth_time=None),
    "no subject": lambda u, a: hint_for(u, a, sub=None),
    "audience list": lambda u, a: hint_for(u, a, aud=[a.client_id]),
    "hs256": lambda u, a: jwt.encode(
        {
            "iss": settings.SITE_URL,
            "sub": u.get_username(),
            "aud": a.client_id,
            "exp": 4102444800,
            "iat": 1,
            "auth_time": 1,
        },
        "k" * 32,
        algorithm="HS256",
        headers={"kid": active_signing_key().kid},
    ),
    "alg none": lambda u, a: jwt.encode(
        {"iss": settings.SITE_URL, "sub": u.get_username(), "aud": a.client_id, "exp": 1},
        "",
        algorithm="none",
    ),
    "unknown kid": lambda u, a: jwt.encode(
        jwt.decode(hint_for(u, a), options={"verify_signature": False}),
        Ed25519PrivateKey.generate(),
        algorithm="EdDSA",
        headers={"kid": "nope"},
    ),
    "garbage": lambda u, a: "not-a-token",
    "too long": lambda u, a: "e" * 5000,
}


@pytest.mark.parametrize("reason", UNTRUSTED)
def test_an_untrusted_hint_asks_and_leaves_the_session(
    reason: str, person: User, client: Client, app: OAuthClient
) -> None:
    response = end_session(
        client,
        id_token_hint=UNTRUSTED[reason](person, app),
        client_id=app.client_id,
        post_logout_redirect_uri=BACK,
    )

    assert asks(response)
    assert signed_in(client)
    assert not logouts()


def test_a_hint_of_a_retired_key_asks(
    logged_in_client: Client, owner: User, app: OAuthClient, frozen_clock: FrozenClock
) -> None:
    hint = hint_for(owner, app)
    rotate_signing_key()
    frozen_clock.advance(
        settings.ACCESS_TOKEN_LIFETIME.total_seconds() + 60
    )  # the old key left the JWKS

    response = end_session(logged_in_client, id_token_hint=hint, client_id=app.client_id)

    assert asks(response)
    assert signed_in(logged_in_client)


def test_no_hint_asks(person: User, client: Client, app: OAuthClient) -> None:
    response = end_session(client, client_id=app.client_id, post_logout_redirect_uri=BACK)

    assert asks(response)
    assert signed_in(client)
    assert not logouts()


def test_someone_elses_hint_asks(person: User, client: Client, app: OAuthClient) -> None:
    stranger = make_member("kakao", "4242424242")

    response = end_session(client, id_token_hint=hint_for(stranger, app), client_id=app.client_id)

    assert asks(response)
    assert signed_in(client)


def test_a_password_only_session_asks_for_someone_elses_hint(
    logged_in_client: Client, app: OAuthClient
) -> None:
    logged_in_client.post("/logout")
    logged_in_client.post("/login", {"username": OWNER_USERNAME, "password": OWNER_PASSWORD})
    stranger = make_member("kakao", "4242424242")

    response = end_session(
        logged_in_client, id_token_hint=hint_for(stranger, app), client_id=app.client_id
    )

    assert asks(response)
    assert flow_keys_left(logged_in_client)


def test_a_hint_for_another_app_is_not_used_and_neither_is_the_address(
    logged_in_client: Client, owner: User, app: OAuthClient, other_app: OAuthClient
) -> None:
    response = end_session(
        logged_in_client,
        id_token_hint=hint_for(owner, other_app),
        client_id=app.client_id,
        post_logout_redirect_uri=BACK,
        state="abc",
    )

    assert asks(response)
    assert signed_in(logged_in_client)
    page = response.content.decode()
    assert BACK not in page
    assert app.client_id not in page

    confirmed = logged_in_client.post("/end-session", {"confirm": "1"})
    assert location(confirmed) == "/login"
    assert not signed_in(logged_in_client)


# --- 확인 화면의 POST ---


def test_the_confirm_post_needs_the_csrf_token(member: User, app: OAuthClient) -> None:
    guarded = Client(enforce_csrf_checks=True)
    guarded.force_login(member)
    page = guarded.get(
        "/end-session?" + urlencode({"client_id": app.client_id, "post_logout_redirect_uri": BACK})
    )
    assert asks(page)
    token = guarded.cookies["csrftoken"].value
    fields = {"confirm": "1", "client_id": app.client_id, "post_logout_redirect_uri": BACK}

    assert guarded.post("/end-session", fields).status_code == 403
    assert signed_in(guarded)

    done = guarded.post("/end-session", {**fields, "csrfmiddlewaretoken": token})
    assert location(done) == BACK
    assert not signed_in(guarded)
    assert len(logouts()) == 1


def _guarded_confirm(member: User, app: OAuthClient) -> tuple[Client, dict[str, str]]:
    guarded = Client(enforce_csrf_checks=True)
    guarded.force_login(member)
    page = guarded.get(
        "/end-session?" + urlencode({"client_id": app.client_id, "post_logout_redirect_uri": BACK})
    )
    assert asks(page)
    assert page["Referrer-Policy"] == "strict-origin"
    fields = {
        "confirm": "1",
        "client_id": app.client_id,
        "post_logout_redirect_uri": BACK,
        "csrfmiddlewaretoken": guarded.cookies["csrftoken"].value,
    }
    return guarded, fields


def test_the_confirm_post_with_the_origin_a_browser_sends_under_the_page_policy_ends_the_session(
    member: User, app: OAuthClient
) -> None:
    """Under `strict-origin` the browser sends the page's own origin with the form post."""
    guarded, fields = _guarded_confirm(member, app)

    done = guarded.post("/end-session", fields, headers={"Origin": "http://testserver"})

    assert location(done) == BACK
    assert not signed_in(guarded)
    assert len(logouts()) == 1


@pytest.mark.parametrize("origin", ["null", "https://evil.example", "http://testserver.evil.test"])
def test_the_confirm_post_from_another_or_a_null_origin_is_refused_and_the_session_stays(
    member: User, app: OAuthClient, origin: str
) -> None:
    guarded, fields = _guarded_confirm(member, app)

    refused = guarded.post("/end-session", fields, headers={"Origin": origin})

    assert refused.status_code == 403
    assert signed_in(guarded)
    assert logouts() == []


@pytest.mark.parametrize(
    "address",
    [
        "https://evil.example/signed-out",
        BACK + "x",
        BACK + "/",
        BACK.replace("https", "HTTPS"),
        BACK.replace("app.example.com", "APP.example.com"),
        BACK + "#frag",
        "",
    ],
)
def test_an_unregistered_address_is_never_used(
    address: str, logged_in_client: Client, owner: User, app: OAuthClient
) -> None:
    ended = end_session(
        logged_in_client,
        id_token_hint=hint_for(owner, app),
        client_id=app.client_id,
        post_logout_redirect_uri=address,
    )
    assert location(ended) == "/login"

    # The confirm screen's hidden values are not trusted either: checked again from scratch.
    logged_in_client.force_login(owner)
    confirmed = logged_in_client.post(
        "/end-session",
        {"confirm": "1", "client_id": app.client_id, "post_logout_redirect_uri": address},
    )
    assert location(confirmed) == "/login"


def test_a_switched_off_client_gets_nobody_back(
    logged_in_client: Client, owner: User, app: OAuthClient
) -> None:
    hint = hint_for(owner, app)
    app.active = False
    app.save()

    ended = end_session(
        logged_in_client, id_token_hint=hint, client_id=app.client_id, post_logout_redirect_uri=BACK
    )

    assert location(ended) == "/login"
    assert not signed_in(logged_in_client)


def test_the_confirm_post_checks_the_client_again(member_client: Client, app: OAuthClient) -> None:
    app.active = False
    app.save()

    done = member_client.post(
        "/end-session",
        {"confirm": "1", "client_id": app.client_id, "post_logout_redirect_uri": BACK},
    )

    assert location(done) == "/login"
    assert not signed_in(member_client)


@pytest.mark.parametrize("client_id", ["no-such-client", "클라이언트", "x" * 3000])
def test_an_unknown_client_id_is_just_no_client(client_id: str, member_client: Client) -> None:
    done = member_client.post(
        "/end-session",
        {"confirm": "1", "client_id": client_id, "post_logout_redirect_uri": BACK},
    )

    assert location(done) == "/login"
    assert not signed_in(member_client)


def test_the_confirm_screen_keeps_the_hint_out_of_referers(
    member_client: Client, app: OAuthClient
) -> None:
    response = end_session(member_client, client_id=app.client_id)

    # `no-referrer` makes the browser send `Origin: null` with the form; CSRF refuses that
    assert response["Referrer-Policy"] == "strict-origin"
    assert "Content-Security-Policy" not in response  # a `form-action` would stop the redirect home


# --- 앱에서 온 POST ---


def test_a_post_from_the_app_acts_like_the_same_get(
    logged_in_client: Client, owner: User, app: OAuthClient
) -> None:
    form = {
        "id_token_hint": hint_for(owner, app),
        "client_id": app.client_id,
        "post_logout_redirect_uri": BACK,
        "state": "abc",
        "ignored": "x",
    }
    # Another site's POST arrives without the session cookie (SameSite=Lax): it must not read
    # that as 「no session」.
    stranger = Client()
    bounce = stranger.post("/end-session", form)
    assert bounce.status_code == 303
    target = urlsplit(location(bounce))
    assert target.path == "/end-session"
    assert parse_qs(target.query) == {k: [v] for k, v in form.items() if k != "ignored"}
    assert signed_in(logged_in_client)

    followed = logged_in_client.get(location(bounce))

    assert location(followed) == f"{BACK}?state=abc"
    assert not signed_in(logged_in_client)


def test_a_post_does_not_end_the_session_by_itself(member_client: Client, app: OAuthClient) -> None:
    response = member_client.post("/end-session", {"client_id": app.client_id})

    assert response.status_code == 303
    assert signed_in(member_client)


# --- 세션 없음 ---


def test_nobody_signed_in_goes_straight_to_a_registered_address(
    client: Client, app: OAuthClient
) -> None:
    response = end_session(
        client, client_id=app.client_id, post_logout_redirect_uri=BACK, state="s"
    )

    assert location(response) == f"{BACK}?state=s"
    assert not logouts()


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"post_logout_redirect_uri": BACK},
        {"client_id": "nope", "post_logout_redirect_uri": BACK},
        {"client_id": "app", "post_logout_redirect_uri": "https://evil.example/x"},
    ],
)
def test_nobody_signed_in_and_nowhere_to_go_is_the_login_screen(
    params: dict[str, str], client: Client, app: OAuthClient
) -> None:
    params = {k: (app.client_id if v == "app" else v) for k, v in params.items()}

    response = end_session(client, **params)

    assert location(response) == "/login"
    assert not logouts()
    assert "로그아웃했습니다" not in client.get("/login").content.decode()


def test_a_hint_for_another_app_leaves_nobody_a_way_back_even_without_a_session(
    client: Client, owner: User, app: OAuthClient, other_app: OAuthClient
) -> None:
    response = end_session(
        client,
        id_token_hint=hint_for(owner, other_app),
        client_id=app.client_id,
        post_logout_redirect_uri=BACK,
    )

    assert location(response) == "/login"


# --- 돌아가는 주소의 모양 ---


def test_state_is_appended_to_an_address_that_has_a_query(
    member_client: Client, member: User, app: OAuthClient
) -> None:
    set_post_logout_redirect_uris(app, [BACK + "?lang=ko"], actor="test")

    response = end_session(
        member_client,
        id_token_hint=hint_for(member, app),
        client_id=app.client_id,
        post_logout_redirect_uri=BACK + "?lang=ko",
        state="a b&c=d#e",
    )

    target = urlsplit(location(response))
    assert f"{target.scheme}://{target.netloc}{target.path}" == BACK
    assert parse_qs(target.query) == {"lang": ["ko"], "state": ["a b&c=d#e"]}
    assert target.fragment == ""


def test_without_state_none_is_added(member_client: Client, member: User, app: OAuthClient) -> None:
    response = end_session(
        member_client,
        id_token_hint=hint_for(member, app),
        client_id=app.client_id,
        post_logout_redirect_uri=BACK,
    )

    assert location(response) == BACK


def test_logging_out_to_the_login_screen_says_so(
    member_client: Client, member: User, app: OAuthClient
) -> None:
    response = end_session(member_client, id_token_hint=hint_for(member, app))

    assert location(response) == "/login"
    assert "로그아웃했습니다" in member_client.get("/login").content.decode()


# --- 로그인 중간 상태 ---


def test_a_password_only_session_ends_with_a_good_hint(
    logged_in_client: Client, owner: User, app: OAuthClient
) -> None:
    logged_in_client.post("/logout")
    logged_in_client.post(
        "/login", {"username": OWNER_USERNAME, "password": OWNER_PASSWORD, "next": "/account"}
    )
    assert not signed_in(logged_in_client)
    assert flow_keys_left(logged_in_client)  # waiting for the TOTP code

    response = end_session(
        logged_in_client, id_token_hint=hint_for(owner, app), client_id=app.client_id
    )

    assert location(response) == "/login"
    assert flow_keys_left(logged_in_client) == []
    assert logged_in_client.get("/login/totp").status_code == 302  # no pending user any more


@pytest.mark.parametrize("key", FLOW_KEYS)
def test_other_half_done_logins_are_cleared_after_asking(
    key: str, client: Client, app: OAuthClient
) -> None:
    session = client.session
    session[key] = {"x": 1} if key != NEXT_KEY else "/account"
    session.save()

    assert asks(end_session(client, client_id=app.client_id))
    assert flow_keys_left(client) == [key]

    done = client.post(
        "/end-session",
        {"confirm": "1", "client_id": app.client_id, "post_logout_redirect_uri": BACK},
    )

    assert location(done) == BACK
    assert flow_keys_left(client) == []
    assert not logouts()  # nobody was signed in


def test_a_member_waiting_for_the_terms_ends_with_a_good_hint(
    client: Client, app: OAuthClient, signing_key: SigningKey
) -> None:
    waiting = make_member(agreed=False)
    client.force_login(waiting)

    response = end_session(client, id_token_hint=hint_for(waiting, app), client_id=app.client_id)

    assert location(response) == "/login"
    assert not signed_in(client)


def test_an_owner_who_has_not_enrolled_yet_can_still_log_out(
    client: Client, owner: User, app: OAuthClient, signing_key: SigningKey
) -> None:
    client.post("/login", {"username": OWNER_USERNAME, "password": OWNER_PASSWORD})  # → /totp/setup

    response = end_session(client, id_token_hint=hint_for(owner, app), client_id=app.client_id)

    assert location(response) == "/login"
    assert flow_keys_left(client) == []


# --- 끝나는 것은 세션뿐 ---


def test_consent_and_refresh_token_survive_and_authorize_shows_the_login_screen(
    logged_in_client: Client, owner: User, dcr_client: OAuthClient, signing_key: SigningKey
) -> None:
    tokens = obtain_tokens(logged_in_client, dcr_client)
    consents = Consent.objects.count()
    assert consents

    ended = end_session(
        logged_in_client, id_token_hint=hint_for(owner, dcr_client), client_id=dcr_client.client_id
    )
    assert location(ended) == "/login"

    again = logged_in_client.get("/authorize?" + authorize_query(dcr_client))
    assert again.status_code == 302
    assert urlsplit(location(again)).path == "/login"
    assert "code=" not in location(again)
    assert Consent.objects.count() == consents
    assert refresh(use_https(Client()), dcr_client, str(tokens["refresh_token"])).status_code == 200


# --- 발견·등록·기록 ---


def test_discovery_lists_the_endpoint(client: Client) -> None:
    expected = settings.SITE_URL + "/end-session"

    assert authorization_server_metadata()["end_session_endpoint"] == expected
    assert (
        client.get("/.well-known/openid-configuration").json()["end_session_endpoint"] == expected
    )


def test_the_hint_is_not_kept_in_error_reports_or_the_access_log() -> None:
    query = f"id_token_hint={'eyJhbGciOi.' * 3}&client_id=app&state=abc"

    scrubbed = parse_qs(str(_scrub_query(query)))

    assert scrubbed["id_token_hint"] == [FILTERED]
    assert scrubbed["state"] == [FILTERED]
    assert scrubbed["client_id"] == ["app"]
    command = next(
        line
        for line in (Path(__file__).parents[2] / "Dockerfile").read_text().splitlines()
        if line.startswith("CMD")
    )
    assert "%(r)s" not in command  # the request line carries the query string
    assert "%(f)s" not in command  # and so does a Referer
    assert "--access-logformat" in command and "%(U)s" in command


def test_the_column_has_a_database_default() -> None:
    """The previous release's containers insert clients without the column during a deploy."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT COLUMN_DEFAULT FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()"
            " AND TABLE_NAME = 'oauth_client' AND COLUMN_NAME = 'post_logout_redirect_uris'"
        )
        row = cursor.fetchone()
    assert row is not None and row[0] is not None


# --- 등록: 관리 명령과 관리 화면 ---


def logout_uris(client: OAuthClient) -> list[str]:
    client.refresh_from_db()
    return list(client.post_logout_redirect_uris)


def test_the_command_sets_changes_and_clears_the_addresses(app: OAuthClient) -> None:
    call_command(
        "clients", "logout-uris", f"--client-id={app.client_id}", "--uri", BACK, "--uri", BACK + "2"
    )
    assert logout_uris(app) == [BACK, BACK + "2"]

    call_command("clients", "logout-uris", f"--client-id={app.client_id}", "--uri", BACK + "3")
    assert logout_uris(app) == [BACK + "3"]

    call_command("clients", "logout-uris", f"--client-id={app.client_id}", "--clear")
    assert logout_uris(app) == []
    kinds = [event.kind for event in AuditEvent.objects.filter(client_id=app.client_id)]
    assert kinds.count("client.logout_uris_changed") >= 3


@pytest.mark.parametrize(
    "address",
    [
        "http://evil.example/bye",
        "javascript:alert(1)",
        BACK + "#x",
        "https://",
        "/relative",
        BACK + "\nX: y",
        BACK + " x",
    ],
)
def test_the_command_refuses_a_bad_address(address: str, app: OAuthClient) -> None:
    with pytest.raises(CommandError):
        call_command("clients", "logout-uris", f"--client-id={app.client_id}", "--uri", address)

    assert logout_uris(app) == [BACK]


def test_the_command_needs_an_address_or_clear_and_a_known_client(app: OAuthClient) -> None:
    with pytest.raises(CommandError):
        call_command("clients", "logout-uris", f"--client-id={app.client_id}")
    with pytest.raises(CommandError):
        call_command("clients", "logout-uris", "--client-id=nope", "--clear")


def test_a_loopback_public_client_may_use_http_on_loopback(db: None) -> None:
    public = unlinked_public_client("PC", ["http://127.0.0.1:9/cb"], login_info=False, actor="test")

    call_command(
        "clients",
        "logout-uris",
        f"--client-id={public.client_id}",
        "--uri",
        "http://127.0.0.1:9/bye",
    )

    assert logout_uris(public) == ["http://127.0.0.1:9/bye"]
    with pytest.raises(CommandError):
        call_command(
            "clients",
            "logout-uris",
            f"--client-id={public.client_id}",
            "--uri",
            "http://evil.example/bye",
        )


def test_the_admin_form_edits_the_addresses(
    logged_in_client: Client, app: OAuthClient, signing_key: SigningKey
) -> None:
    change = f"{ADMIN_CLIENTS}{app.pk}/change/"
    linked = a_site_resource()  # an active client keeps a site resource (#244)
    OAuthClient.objects.filter(pk=app.pk).update(site_resource=linked)

    def post(uris: str) -> TestResponse:
        return logged_in_client.post(
            change,
            {
                "name": app.name,
                "redirect_uris": f'["{APP_CALLBACK}"]',
                "post_logout_redirect_uris": uris,
                "active": "on",
                "site_resource": linked.pk,
            },
        )

    assert "https여야" in post('["http://evil.example/bye"]').content.decode()
    assert "문자열" in post("[1]").content.decode()
    assert logout_uris(app) == [BACK]

    assert post('["https://app.example.com/new"]').status_code == 302
    assert logout_uris(app) == ["https://app.example.com/new"]

    assert post("[]").status_code == 302
    assert logout_uris(app) == []
    assert re.search(
        r"client\.logout_uris_changed", " ".join(e.kind for e in AuditEvent.objects.all())
    )
