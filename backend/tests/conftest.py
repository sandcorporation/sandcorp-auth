"""Shared fixtures for backend HTTP-boundary tests.

Fake adapters get registered here as they appear: `frozen_clock`, `recording_randomness`,
`fake_http` (documents by URL, host addresses by name), `fake_providers` (autouse: Google,
Kakao and GitHub at the HTTP boundary, see `FakeProviders`).
`signing_key` gives a test an active token signing key.
`owner` is the owner account (before TOTP enrollment); `logged_in_client` is a test client that
finished password + TOTP (Django `login()` done), with `frozen_clock` running.
`make_member()` makes a Sandcorp member account the way a social login will (#36); `member` is
one with a Google identity, `member_client` a test client logged in as that member.
"""

import hashlib
import json
import os
import resource
import time
from collections.abc import Generator, Iterator
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings
from django.contrib.auth.models import User
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import Client
from django.utils import timezone
from jwt.algorithms import RSAAlgorithm

from accounts.models import TermsDocument
from adapters.clock import set_clock
from adapters.http import DocumentTooLarge, FetchedDocument, FetchError, set_http_client
from adapters.randomness import set_randomness
from adapters.social_http import set_provider_http
from adapters.webhook_http import set_webhook_http
from oauth.models import Client as OAuthClient
from oauth.models import Resource, Scope, SigningKey
from services import signing
from services.confidential_clients import IssuedClient, create_confidential_client
from services.members import ExternalProfile, create_member
from services.oidc import USERINFO_RESOURCE
from services.owner import create_owner
from services.public_clients import create_public_client
from services.signing import RS256, create_signing_key
from services.terms import agree_to_terms, current_documents
from services.totp import current_code, enrollment_device
from tests.fake_authenticator import FakeAuthenticator

if TYPE_CHECKING:
    from collections.abc import Mapping

    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

if TYPE_CHECKING:  # the test client's response type exists only in django-stubs
    from django.test.client import _MonkeyPatchedWSGIResponse as TestResponse

OWNER_USERNAME = "farrar142"
OWNER_PASSWORD = "correct horse battery staple"


class FrozenClock:
    """A clock that only moves when the test says so."""

    def __init__(self, start: datetime) -> None:
        self._now = start

    def now(self) -> datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += timedelta(seconds=seconds)


@pytest.fixture
def frozen_clock(monkeypatch: pytest.MonkeyPatch) -> Iterator[FrozenClock]:
    """Freeze `get_clock().now()` at 2026-01-01T00:00:00Z; `advance(seconds)` moves it.

    Django's own `timezone.now()` (session expiry, last_login) follows the same clock.
    """
    clock = FrozenClock(datetime(2026, 1, 1, tzinfo=UTC))
    monkeypatch.setattr(timezone, "now", clock.now)
    previous = set_clock(clock)
    yield clock
    set_clock(previous)


class RecordingRandomness:
    """Deterministic, distinct bytes per call; remembers everything it handed out."""

    def __init__(self) -> None:
        self.issued: list[bytes] = []

    def token_bytes(self, n: int) -> bytes:
        block = hashlib.sha256(len(self.issued).to_bytes(4, "big")).digest()
        out = (block * (n // len(block) + 1))[:n]
        self.issued.append(out)
        return out


@pytest.fixture
def recording_randomness() -> Iterator[RecordingRandomness]:
    """Install a deterministic randomness source whose outputs the test can inspect."""
    randomness = RecordingRandomness()
    previous = set_randomness(randomness)
    yield randomness
    set_randomness(previous)


@pytest.fixture
def signing_key(db: None) -> SigningKey:
    """An active signing key (same as `manage.py signing_keys create`)."""
    return create_signing_key()


@pytest.fixture(scope="session")
def _rsa_test_key() -> RSAPrivateKey:
    """One RSA key of the production size for the whole run (generating one costs a second)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=signing.RSA_KEY_BITS)


@pytest.fixture
def rsa_keygen(_rsa_test_key: RSAPrivateKey, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """`signing.generate_rsa_key` hands out the shared key (sizes asked for are recorded)."""
    sizes: list[int] = []

    def generate(bits: int) -> RSAPrivateKey:
        sizes.append(bits)
        return _rsa_test_key

    monkeypatch.setattr(signing, "generate_rsa_key", generate)
    return sizes


@pytest.fixture
def rsa_signing_key(db: None, rsa_keygen: list[int]) -> SigningKey:
    """An active RS256 signing key (same as `manage.py signing_keys create --algorithm RS256`)."""
    return create_signing_key(RS256)


@pytest.fixture
def owner(db: None) -> User:
    """The owner account, as `manage.py owner create` makes it (TOTP not enrolled yet)."""
    return create_owner(OWNER_USERNAME, OWNER_PASSWORD)


def totp_code(user: User) -> str:
    """The code the owner's authenticator shows at `get_clock().now()`."""
    return current_code(enrollment_device(user))


@pytest.fixture
def logged_in_client(client: Client, owner: User, frozen_clock: FrozenClock) -> Client:
    """A client logged in with password + TOTP (enrolled on the way). The code's time step is
    used up: advance the clock 30 s before asking for another code."""
    client.post("/login", {"username": OWNER_USERNAME, "password": OWNER_PASSWORD})
    client.post("/totp/setup", {"code": totp_code(owner)})
    return client


MEMBER_NAME = "김회원"
MEMBER_EMAIL = "member@example.com"


def make_member(
    provider: str = "google",
    provider_sub: str = "108234567890123456789",
    *,
    email: str = MEMBER_EMAIL,
    email_verified: bool = True,
    name: str = MEMBER_NAME,
    agreed: bool = True,
) -> User:
    """A member account with one external identity. `agreed` (the default) also has it agree
    to the current terms (registering a first version of each document if there is none), so
    it is 「활성」 and may get tokens; `agreed=False` leaves it 「동의 대기」 as a first social
    login does."""
    user = create_member(
        ExternalProfile(
            provider=provider,
            provider_sub=provider_sub,
            email=email,
            email_verified=email_verified,
            display_name=name,
        )
    )
    documents = ensure_terms_documents()
    if agreed:
        agree_to_terms(user, document_ids=[d.pk for d in documents], age_confirmed=True)
    return user


TERMS_URL = "https://sandcorporation.github.io/privacy-and-terms/account/{kind}/"


def ensure_terms_documents() -> list[TermsDocument]:
    """A first version (in effect since 2020) of each terms document unless one exists."""
    for kind in TermsDocument.Kind:
        if not TermsDocument.objects.filter(kind=kind).exists():
            TermsDocument.objects.create(
                kind=kind,
                version="2020-01",
                effective_date=date(2020, 1, 1),
                url=TERMS_URL.format(kind=kind.value),
                created_at=timezone.now(),
            )
    return list(current_documents())


@pytest.fixture
def member(db: None) -> User:
    """A member who signed up with Google (verified email, display name)."""
    return make_member()


@pytest.fixture
def member_client(client: Client, member: User, frozen_clock: FrozenClock) -> Client:
    """A test client whose session is the member's (Django `login()` done)."""
    client.force_login(member)
    return client


@pytest.fixture
def fake_authenticator() -> FakeAuthenticator:
    """The browser's authenticator for passkey tests (`tests/fake_authenticator.py`): one
    credential that answers with real, signed WebAuthn responses for this site's rp id and
    origin."""
    return FakeAuthenticator(settings.WEBAUTHN_RP_ID, settings.WEBAUTHN_ORIGIN)


class FakeHttp:
    """Answers `fetch_json` from documents the test put in, and `resolve` from a host table
    (every host resolves to a public address unless the test says otherwise)."""

    PUBLIC_ADDRESS = "93.184.215.14"

    def __init__(self) -> None:
        self.documents: dict[str, FetchedDocument] = {}
        self.addresses: dict[str, list[str]] = {}
        # Answers for successive `resolve` calls of one host, consumed before `addresses`
        # (a DNS rebinding: public at check time, private afterwards).
        self.rebinding: dict[str, list[list[str]]] = {}
        self.resolved: list[str] = []
        self.fetched: list[str] = []
        # The address each fetch was pinned to, parallel to `fetched`.
        self.fetched_addresses: list[str] = []

    def put_json(
        self,
        url: str,
        document: object,
        *,
        cache_control: str | None = None,
        content_type: str = "application/json",
    ) -> None:
        headers = {"content-type": content_type}
        if cache_control is not None:
            headers["cache-control"] = cache_control
        body = document if isinstance(document, bytes) else json.dumps(document).encode()
        self.documents[url] = FetchedDocument(200, headers, body)

    def resolve(self, host: str) -> list[str]:
        self.resolved.append(host)
        if self.rebinding.get(host):
            return self.rebinding[host].pop(0)
        return self.addresses.get(host, [self.PUBLIC_ADDRESS])

    def fetch_json(
        self, url: str, *, address: str, max_bytes: int, timeout: float
    ) -> FetchedDocument:
        self.fetched.append(url)
        self.fetched_addresses.append(address)
        if url not in self.documents:
            raise FetchError(f"no fake document at {url}")
        document = self.documents[url]
        if len(document.body) > max_bytes:  # like the real adapter (the kit refuses the body)
            raise DocumentTooLarge("document too large")
        return FetchedDocument(document.status, document.headers, document.body)


@pytest.fixture
def fake_http() -> Iterator[FakeHttp]:
    """Install a fake HTTP client; `put_json(url, doc)` registers a document, `fetched` records
    every fetch (`fetched_addresses` the address it was pinned to), `addresses[host] = [...]`
    overrides name resolution, `resolved` records every resolution."""
    fake = FakeHttp()
    previous = set_http_client(fake)
    yield fake
    set_http_client(previous)


def cimd_document(url: str, **overrides: object) -> dict[str, object]:
    """A valid client metadata document published at `url`."""
    document: dict[str, object] = {
        "client_id": url,
        "client_name": "Example MCP client",
        "redirect_uris": ["https://app.example/callback", "http://localhost:3000/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }
    document.update(overrides)
    return document


CIMD_URL = "https://app.example/client.json"


def register(client: Client, **metadata: object) -> tuple[int, dict[str, object]]:
    """POST /register with a valid public-client body, overridden by `metadata`."""
    body: dict[str, object] = {
        "client_name": "Claude Code",
        "redirect_uris": ["http://localhost:33418/callback"],
    }
    body.update(metadata)
    response = client.post("/register", json.dumps(body), content_type="application/json")
    payload: dict[str, object] = response.json()
    return response.status_code, payload


@pytest.fixture
def dcr_client(client: Client, db: None) -> OAuthClient:
    """A public client registered through POST /register (redirect_uri
    http://localhost:33418/callback)."""
    status, payload = register(client)
    assert status == 201, payload
    return OAuthClient.objects.get(client_id=payload["client_id"])


@pytest.fixture
def cimd_client(fake_http: FakeHttp, frozen_clock: FrozenClock, db: None) -> OAuthClient:
    """A CIMD client (client_id `CIMD_URL`) fetched through the fake HTTP adapter at the
    frozen clock's start; cached for an hour."""
    from oauth.server import server

    fake_http.put_json(CIMD_URL, cimd_document(CIMD_URL))
    found: OAuthClient | None = server.query_client(CIMD_URL)
    assert found is not None
    return found


PORTFOLIO = "https://sandcorp.co.kr/mcp"


class FakeProviders:
    """Stands in for Google, Kakao and GitHub at the HTTP boundary (`adapters.social_http`), so the
    real id_token checks run against tokens signed by a test RSA key.

    A test registers what the provider will say for a code: `google_codes[code] = claims`
    (signed with the test key; a `str` is sent as the id_token as it is) and
    `kakao_codes[code] = user` (the `/v2/user/me` document) and `github_codes[code] = answer`
    (`{"user": <the /user document>, "emails": <the /user/emails list>}`; `"emails": "denied"`
    answers 403, `{"token_error": …}` is GitHub's 200-with-error token answer). Codes are single
    use. `posted` records every form post (url, data), `requested` every GET url (`get_headers`
    its headers); anything else raises FetchError."""

    def __init__(self) -> None:
        self.google_codes: dict[str, dict[str, object] | str] = {}
        self.kakao_codes: dict[str, dict[str, object]] = {}
        self.kakao_tokens: dict[str, dict[str, object]] = {}
        self.github_codes: dict[str, dict[str, object]] = {}
        self.github_tokens: dict[str, dict[str, object]] = {}
        self.get_headers: list[dict[str, str]] = []
        self.posted: list[tuple[str, dict[str, str]]] = []
        self.requested: list[str] = []
        # provider -> what its token answer says for `token_type` (None: the field is left out)
        self.token_types: dict[str, object] = {}

    def _token_answer(self, provider: str, body: dict[str, object]) -> FetchedDocument:
        body["token_type"] = self.token_types.get(provider, body["token_type"])
        return self._json({name: value for name, value in body.items() if value is not None})

    @staticmethod
    def sign(claims: dict[str, object], *, key: RSAPrivateKey | None = None) -> str:
        return jwt.encode(
            claims, key or _google_key(), algorithm="RS256", headers={"kid": GOOGLE_KID}
        )

    @staticmethod
    def _json(document: object, status: int = 200) -> FetchedDocument:
        return FetchedDocument(
            status, {"content-type": "application/json"}, json.dumps(document).encode()
        )

    def post_form(self, url: str, data: Mapping[str, str]) -> FetchedDocument:
        from services.social_providers import GITHUB_TOKEN_URL, GOOGLE_TOKEN_URL, KAKAO_TOKEN_URL

        self.posted.append((url, dict(data)))
        code = data.get("code", "")
        if url == GOOGLE_TOKEN_URL:
            claims = self.google_codes.pop(code, None)
            if claims is None:
                return self._json({"error": "invalid_grant"}, 400)
            token = claims if isinstance(claims, str) else self.sign(claims)
            return self._token_answer(
                "google", {"access_token": "ya29.fake", "token_type": "Bearer", "id_token": token}
            )
        if url == KAKAO_TOKEN_URL:
            user = self.kakao_codes.pop(code, None)
            if user is None:
                return self._json({"error": "invalid_grant"}, 400)
            access_token = f"kakao-at-{len(self.kakao_tokens)}"
            self.kakao_tokens[access_token] = user
            return self._token_answer(
                "kakao", {"access_token": access_token, "token_type": "bearer"}
            )
        if url == GITHUB_TOKEN_URL:
            answer = self.github_codes.pop(code, None)
            if answer is None:  # GitHub answers 200 with an error object
                return self._json({"error": "bad_verification_code"})
            if "token_error" in answer:
                return self._json({"error": answer["token_error"]})
            access_token = f"gho_fake{len(self.github_tokens)}"
            self.github_tokens[access_token] = answer
            return self._token_answer(
                "github",
                {
                    "access_token": access_token,
                    "token_type": "bearer",
                    "scope": "read:user,user:email",
                },
            )
        raise FetchError(f"no fake provider at {url}")

    def get(self, url: str, *, headers: Mapping[str, str]) -> FetchedDocument:
        from services.social_providers import (
            GITHUB_EMAILS_URL,
            GITHUB_USER_URL,
            GOOGLE_JWKS_URL,
            KAKAO_USER_URL,
        )

        self.requested.append(url)
        self.get_headers.append(dict(headers))
        if url == GOOGLE_JWKS_URL:
            jwk = json.loads(RSAAlgorithm.to_jwk(_google_key().public_key()))
            return self._json({"keys": [{**jwk, "kid": GOOGLE_KID, "alg": "RS256", "use": "sig"}]})
        if url == KAKAO_USER_URL:
            token = headers.get("Authorization", "").removeprefix("Bearer ")
            if token not in self.kakao_tokens:
                return self._json({"msg": "this access token does not exist", "code": -401}, 401)
            return self._json(self.kakao_tokens[token])
        if url in (GITHUB_USER_URL, GITHUB_EMAILS_URL):
            answer = self.github_tokens.get(
                headers.get("Authorization", "").removeprefix("Bearer ")
            )
            if answer is None:
                return self._json({"message": "Bad credentials"}, 401)
            document = answer["user"] if url == GITHUB_USER_URL else answer["emails"]
            if document == "denied":
                return self._json({"message": "Resource not accessible by integration"}, 403)
            return self._json(document)
        raise FetchError(f"no fake provider at {url}")


GOOGLE_KID = "test-google-kid"
_GOOGLE_KEYS: list[RSAPrivateKey] = []


def _google_key() -> RSAPrivateKey:
    """One RSA key per test run (generating one is slow)."""
    if not _GOOGLE_KEYS:
        _GOOGLE_KEYS.append(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    return _GOOGLE_KEYS[0]


def pytest_configure(config: pytest.Config) -> None:
    """transaction=True 시험 뒤의 flush를 쓴 표만 비우는 것으로 바꾼다(A7, tests/fast_flush.py)."""
    from tests import fast_flush

    fast_flush.install()


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", ""}  # noqa: S104


@pytest.fixture(scope="session", autouse=True)
def _no_outside_network() -> Iterator[None]:
    """시험 바깥 망 차단(A12): 이름 해석과 연결은 이 컴퓨터(DB·시험 서버)만 된다.

    외부 호출은 서비스 경계의 가짜(`fake_http` 등)가 막는다. 그것을 지나쳐 진짜 소켓이 열리면
    조용히 나가는 대신 시험이 실패한다.
    """
    import socket

    real_getaddrinfo = socket.getaddrinfo
    real_connect = socket.socket.connect

    def getaddrinfo(host: object, *args: object, **kwargs: object) -> object:
        name = host.decode() if isinstance(host, bytes) else host
        if name is not None and name not in _LOCAL_HOSTS:
            raise OSError(f"시험에서 바깥 이름 해석 금지: {name}")
        return real_getaddrinfo(host, *args, **kwargs)  # type: ignore[arg-type]

    def connect(self: socket.socket, address: object) -> None:
        if isinstance(address, tuple) and str(address[0]) not in _LOCAL_HOSTS:
            raise OSError(f"시험에서 바깥 연결 금지: {address[0]}")
        real_connect(self, address)  # type: ignore[arg-type]

    socket.getaddrinfo = getaddrinfo  # type: ignore[assignment]
    socket.socket.connect = connect  # type: ignore[method-assign,assignment]
    try:
        yield
    finally:
        socket.getaddrinfo = real_getaddrinfo
        socket.socket.connect = real_connect  # type: ignore[method-assign]


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """`transaction=True` 시험은 늘 맨 뒤로.

    끝나면 마이그레이션이 넣은 자료(Resource 등)가 비어, 뒤에 일반 시험이 오면 안 된다.
    pytest-django가 이 순서를 만들지만 `--random-order`(E2)가 섞은 뒤라 다시 세운다.
    안정 정렬이라 묶음 안의 (무작위) 순서는 그대로다.
    """

    def transactional(item: pytest.Item) -> bool:
        marker = item.get_closest_marker("django_db")
        return bool(marker and marker.kwargs.get("transaction"))

    items.sort(key=transactional)


@pytest.fixture(scope="session", autouse=True)
def _warm_up_before_any_test() -> None:
    """첫 시험이 처음 치르는 비용을 시험 본문(CPU 한도)이 아니라 준비 단계에서 치른다.

    A6 URLconf: 첫 요청의 URL 해석·뷰 import. A9 무거운 준비: 시험용 RSA 키 생성(0.1~0.5초)과
    OAuth 서버·서명·TOTP·QR 모듈 import(첫 요청에서 늦게 들어온다).
    """
    from django.urls import get_resolver

    assert get_resolver().url_patterns
    _google_key()
    import authlib.integrations.django_oauth2  # noqa: F401
    import qrcode  # noqa: F401

    import oauth.views  # noqa: F401
    import services.oidc  # noqa: F401
    import services.totp  # noqa: F401


@pytest.fixture(autouse=True)
def fake_providers() -> Iterator[FakeProviders]:
    """Every test talks to fake Google/Kakao/GitHub (never the real ones)."""
    fake = FakeProviders()
    previous = set_provider_http(fake)
    yield fake
    set_provider_http(previous)


class FakeWebhooks:
    """Records every webhook POST; answers with the queued `answers` (a status, or a
    FetchError to raise), 200 once they run out."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes, dict[str, str]]] = []
        self.answers: list[int | FetchError] = []

    def post(self, url: str, body: bytes, *, headers: Mapping[str, str]) -> int:
        self.sent.append((url, body, dict(headers)))
        answer = self.answers.pop(0) if self.answers else 200
        if isinstance(answer, FetchError):
            raise answer
        return answer


@pytest.fixture(autouse=True)
def fake_webhooks() -> Iterator[FakeWebhooks]:
    """Every test's webhooks go to a fake (never a real host)."""
    fake = FakeWebhooks()
    previous = set_webhook_http(fake)
    yield fake
    set_webhook_http(previous)


NEWS = "https://news.sandcorp.co.kr/mcp"
PKCE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-padding-for-43-chars"


def take_members(app: OAuthClient) -> OAuthClient:
    """Make `app` the client of a site that takes members: registered by the administrator,
    linked to the portfolio resource, and every resource there is now but the login info one
    open to our sites."""
    Resource.objects.exclude(url=USERINFO_RESOURCE).update(member_access="our_sites")
    OAuthClient.objects.filter(pk=app.pk).update(
        registered_via=OAuthClient.Via.ADMIN,
        site_resource=Resource.objects.get(url=PORTFOLIO),
    )
    app.refresh_from_db()
    return app


def stop_taking_members(app: OAuthClient) -> None:
    """Move `app` off the site `take_members` linked, onto a closed one: a link is changed,
    never cleared (#244, #245)."""
    site = a_site_resource()
    Resource.objects.filter(pk=site.pk).update(member_access="closed")
    OAuthClient.objects.filter(pk=app.pk).update(site_resource=site)


TEST_SITE = "https://site.example.com/api"


def a_site_resource() -> Resource:
    """A closed resource to make a client with, where the test is not about its site: creating a
    client needs one (#244)."""
    return Resource.objects.get_or_create(url=TEST_SITE, defaults={"name": "test site"})[0]


def unlink_site(app: OAuthClient) -> None:
    """Turn `app` off and take its site resource away behind the services' back: no command or
    screen can (#244), but such a row is there from before. The database keeps an active one
    linked (#245)."""
    OAuthClient.objects.filter(pk=app.pk).update(active=False, site_resource=None)
    app.active, app.site_resource = False, None


def without_a_site(app: OAuthClient) -> OAuthClient:
    """`app` as the login decision would see it with no site resource. Not saved: the database
    holds no such active row (#245)."""
    found = OAuthClient.objects.get(pk=app.pk)
    found.site_resource = None
    return found


def closed_confidential_client(
    name: str, redirect_uris: list[str], *, actor: str = "test", ip: str = ""
) -> IssuedClient:
    """A confidential client of a closed site: it takes no member."""
    return create_confidential_client(
        name, redirect_uris, site_resource=a_site_resource(), actor=actor, ip=ip
    )


def closed_public_client(
    name: str, redirect_uris: list[str], *, login_info: bool, actor: str = "test", ip: str = ""
) -> OAuthClient:
    """A public client of a closed site: it takes no member."""
    return create_public_client(
        name,
        redirect_uris,
        login_info=login_info,
        site_resource=a_site_resource(),
        actor=actor,
        ip=ip,
    )


def open_to_self_registered(url: str, *scopes: str) -> None:
    """Set the resource at `url` to 「모든 AI 앱까지」 with `scopes` (made if missing) opened to
    members: what a self-registered client needs."""
    resource = Resource.objects.get(url=url)
    Resource.objects.filter(pk=resource.pk).update(member_access="all_apps")
    for name in scopes:
        Scope.objects.update_or_create(
            resource=resource,
            name=name,
            defaults={"members_allowed": True},
            create_defaults={"members_allowed": True, "description": name},
        )


def use_https(client: Client) -> Client:
    """Make every later request of `client` arrive over https (as behind NPMplus): authlib
    refuses OAuth requests over plain http."""
    client.defaults["HTTP_X_FORWARDED_PROTO"] = "https"
    return client


def authorize_query(oauth_client: OAuthClient, **overrides: str | None) -> str:
    """A valid /authorize query for `oauth_client` (its first redirect URI, the portfolio
    resource, scope `admin`, S256 challenge of `PKCE_VERIFIER`). An override of None drops
    that parameter."""
    from authlib.oauth2.rfc7636 import create_s256_code_challenge

    params: dict[str, str | None] = {
        "response_type": "code",
        "client_id": oauth_client.client_id,
        "redirect_uri": oauth_client.redirect_uris[0],
        "state": "xyz",
        "code_challenge": create_s256_code_challenge(PKCE_VERIFIER),
        "code_challenge_method": "S256",
        "resource": PORTFOLIO,
        "scope": "admin",
    }
    params.update(overrides)
    return urlencode({key: value for key, value in params.items() if value is not None})


def obtain_authorization_code(
    client: Client, oauth_client: OAuthClient, **overrides: str | None
) -> tuple[str, str]:
    """Run /authorize as the logged-in owner (allowing on the consent screen if it shows) and
    return `(code, code_verifier)` from the redirect."""
    use_https(client)
    url = "/authorize?" + authorize_query(oauth_client, **overrides)
    response = client.get(url)
    if response.status_code == 200:
        response = client.post(url, {"decision": "allow"})
    assert response.status_code == 302, response.content
    query = parse_qs(urlsplit(response["Location"]).query)
    return query["code"][0], PKCE_VERIFIER


TOKEN_FIELDS = {"access_token", "token_type", "expires_in", "refresh_token", "scope"}


def exchange_code(
    client: Client, oauth_client: OAuthClient, code: str, verifier: str, /, **overrides: str | None
) -> TestResponse:
    """POST /token with `grant_type=authorization_code` for `oauth_client` (a public client:
    `client_id` in the form). An override of None drops that field."""
    use_https(client)
    form: dict[str, str | None] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": oauth_client.redirect_uris[0],
        "client_id": oauth_client.client_id,
        "code_verifier": verifier,
    }
    form.update(overrides)
    return client.post("/token", {key: value for key, value in form.items() if value is not None})


def obtain_tokens(
    client: Client, oauth_client: OAuthClient, **authorize_overrides: str | None
) -> dict[str, str | int]:
    """Authorize as the logged-in owner, exchange the code, and return the token response
    (`access_token`, `token_type`, `expires_in`, `refresh_token`, `scope`)."""
    code, verifier = obtain_authorization_code(client, oauth_client, **authorize_overrides)
    response = exchange_code(client, oauth_client, code, verifier)
    assert response.status_code == 200, response.content
    tokens: dict[str, str | int] = response.json()
    return tokens


def refresh(
    client: Client, oauth_client: OAuthClient, refresh_token: str, /, **overrides: str | None
) -> TestResponse:
    """POST /token with `grant_type=refresh_token` for `oauth_client` (a public client:
    `client_id` in the form). An override of None drops that field."""
    use_https(client)
    form: dict[str, str | None] = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": oauth_client.client_id,
    }
    form.update(overrides)
    return client.post("/token", {key: value for key, value in form.items() if value is not None})


@pytest.fixture
def schema_back_at_head(transactional_db: None) -> Iterator[None]:
    """For a test that migrates the schema backwards: bring it to the newest migration again when
    the test ends, pass or fail, before the database is emptied for the next test. The CPU budget
    measures the test body only, so this clean-up does not count — and it does not grow the body
    with every migration the project adds. A test that asserts what the way forward leaves behind
    migrates forward itself, in its body. Rows that would stop a forward migration must be gone by
    then (the test's own `finally`)."""
    yield
    executor = MigrationExecutor(connection)
    executor.migrate(executor.loader.graph.leaf_nodes())


# --- Per-test CPU budget (CLAUDE.md 「명령」 시험) ---
_DEFAULT_LIMIT = "1.0"
_CPU_LIMIT_SECONDS = float(os.environ.get("TEST_CPU_LIMIT", _DEFAULT_LIMIT))

# item 에 속성을 붙이지 않고 stash 에 둔다 — mypy 가 속성 대입을 막고, stash 는 타입이 있다.
_spent_key = pytest.StashKey[float]()


def _extra_charged_cpu_seconds() -> float:
    """자식 프로세스 중 `RUSAGE_CHILDREN` 에 안 잡히는 몫이 있으면 여기서 더한다.

    예: multiprocessing forkserver 의 자식은 이 프로세스의 자식이 아니다 — 자식이 자기 사용량을
    돌려주게 해서 합산한다 (codemit `tests/boot_process.py` 의 `charged_cpu_seconds`).
    그런 것이 없으면 0.0 그대로 둔다.
    """

    return 0.0


def _cpu_seconds() -> float:
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (
        time.process_time() + children.ru_utime + children.ru_stime + _extra_charged_cpu_seconds()
    )


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None]:
    started = _cpu_seconds()
    try:
        return (yield)
    finally:
        item.stash[_spent_key] = _cpu_seconds() - started


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    spent = item.stash.get(_spent_key, None)
    if report.when == "call" and spent is not None:
        # junitxml 은 teardown 보고서의 user_properties 를 쓰고, pytest 는 보고서마다 item 의
        # 목록을 복사한다 — item 과 report 양쪽에 넣어야 junit 에 남는다 (codemit #701).
        item.user_properties.append(("cpu_seconds", round(spent, 3)))
        report.user_properties.append(("cpu_seconds", round(spent, 3)))
        if _CPU_LIMIT_SECONDS > 0 and spent > _CPU_LIMIT_SECONDS and report.passed:
            report.outcome = "failed"
            report.longrepr = (
                f"시험 본문이 CPU {spent:.2f}초를 썼다 — 한도 {_CPU_LIMIT_SECONDS:g}초"
                " (TEST_CPU_LIMIT). 원인을 찾아 줄인다; 한도를 늘리지 않는다."
            )
    return report
