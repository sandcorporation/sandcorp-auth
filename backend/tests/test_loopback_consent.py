"""A self-registered public client (DCR, CIMD) that takes its code on a loopback address is
asked for consent on every /authorize (RFC 8252 §8.6, #234)."""

from collections.abc import Callable
from typing import Literal
from urllib.parse import parse_qs, urlsplit

import pytest
from django.test import Client

from oauth.models import AuthorizationCode, Consent, SigningKey
from oauth.models import Client as OAuthClient
from services.confidential_clients import create_confidential_client
from services.public_clients import create_public_client
from tests.conftest import (
    CIMD_URL,
    PKCE_VERIFIER,
    PORTFOLIO,
    FakeHttp,
    authorize_query,
    cimd_document,
    exchange_code,
    obtain_authorization_code,
    obtain_tokens,
    open_to_self_registered,
    refresh,
    register,
    use_https,
)

pytestmark = pytest.mark.django_db

Via = Literal["dcr", "cimd"]
MakeApp = Callable[..., OAuthClient]

WEB = "https://app.example.com/callback"
LOOPBACK = "http://127.0.0.1:33418/callback"


@pytest.fixture
def make_app(client: Client, fake_http: FakeHttp, frozen_clock: object) -> MakeApp:
    """A self-registered public client with these redirect URIs, registered through DCR or
    described by a CIMD document."""

    def make(via: Via, *uris: str) -> OAuthClient:
        if via == "dcr":
            status, payload = register(client, redirect_uris=list(uris))
            assert status == 201, payload
            return OAuthClient.objects.get(client_id=payload["client_id"])
        from oauth.server import server

        fake_http.put_json(CIMD_URL, cimd_document(CIMD_URL, redirect_uris=list(uris)))
        found: OAuthClient | None = server.query_client(CIMD_URL)
        assert found is not None
        return found

    return make


def authorize(client: Client, app: OAuthClient, **overrides: str | None) -> str:
    use_https(client)
    return "/authorize?" + authorize_query(app, **{"scope": "login", **overrides})


def assert_consent_screen(client: Client, url: str) -> None:
    codes = AuthorizationCode.objects.count()

    response = client.get(url)

    assert response.status_code == 200, response.get("Location")
    assert 'name="decision"' in response.content.decode()
    assert AuthorizationCode.objects.count() == codes


def assert_code_at_once(client: Client, url: str) -> None:
    response = client.get(url)

    assert response.status_code == 302, response.content
    assert "code" in parse_qs(urlsplit(response["Location"]).query)


def consent_to(client: Client, app: OAuthClient, **overrides: str | None) -> None:
    obtain_authorization_code(client, app, **{"scope": "login", **overrides})


def consent_rows() -> list[dict[str, object]]:
    return [dict(row) for row in Consent.objects.order_by("id").values()]


# Rule 1


@pytest.mark.parametrize("host", ["127.0.0.1", "[::1]", "localhost"])
@pytest.mark.parametrize("via", ["dcr", "cimd"])
@pytest.mark.parametrize("who", ["logged_in_client", "member_client"])
def test_loopback_request_asks_even_with_a_live_consent(
    request: pytest.FixtureRequest, make_app: MakeApp, who: str, via: Via, host: str
) -> None:
    browser: Client = request.getfixturevalue(who)
    app = make_app(via, f"http://{host}:33418/callback")
    open_to_self_registered(PORTFOLIO, "login")
    consent_to(browser, app)

    assert_consent_screen(browser, authorize(browser, app))


@pytest.mark.parametrize(
    "uri",
    [
        "https://localhost/callback",
        "https://LocalHost:8443/callback",
        "http://LOCALHOST:33418/callback",
        "https://127.0.0.1/callback",
        "https://[::1]:8443/callback",
    ],
)
def test_the_host_decides_not_the_scheme_or_the_case(
    logged_in_client: Client, make_app: MakeApp, uri: str
) -> None:
    app = make_app("dcr", uri)
    consent_to(logged_in_client, app)

    assert_consent_screen(logged_in_client, authorize(logged_in_client, app))


def test_prompt_none_gets_the_consent_screen_not_a_code(
    logged_in_client: Client, make_app: MakeApp
) -> None:
    app = make_app("dcr", LOOPBACK)
    consent_to(logged_in_client, app)

    assert_consent_screen(logged_in_client, authorize(logged_in_client, app, prompt="none"))


def test_allowing_again_keeps_the_consent_and_the_other_connection(
    logged_in_client: Client, make_app: MakeApp, signing_key: SigningKey
) -> None:
    app = make_app("dcr", LOOPBACK)
    first = obtain_tokens(logged_in_client, app, scope="admin login")
    before = consent_rows()
    url = authorize(logged_in_client, app)  # a part of what was consented to

    assert_consent_screen(logged_in_client, url)
    allowed = logged_in_client.post(url, {"decision": "allow"})

    assert allowed.status_code == 302, allowed.content
    code = parse_qs(urlsplit(allowed["Location"]).query)["code"][0]
    assert consent_rows() == before
    assert exchange_code(logged_in_client, app, code, PKCE_VERIFIER).status_code == 200
    renewed = refresh(logged_in_client, app, str(first["refresh_token"]))
    assert renewed.status_code == 200, renewed.content


# Rule 2


@pytest.mark.parametrize(
    "web",
    [WEB, "https://localhost.example.com/callback"],
)
@pytest.mark.parametrize("via", ["dcr", "cimd"])
def test_web_address_of_the_same_client_gets_a_code_at_once(
    logged_in_client: Client, make_app: MakeApp, via: Via, web: str
) -> None:
    app = make_app(via, LOOPBACK, web)
    consent_to(logged_in_client, app, redirect_uri=web)

    assert_code_at_once(logged_in_client, authorize(logged_in_client, app, redirect_uri=web))


def test_the_redirect_uri_of_this_request_decides(
    logged_in_client: Client, make_app: MakeApp
) -> None:
    app = make_app("dcr", WEB, LOOPBACK)
    consent_to(logged_in_client, app, redirect_uri=WEB)

    assert_consent_screen(logged_in_client, authorize(logged_in_client, app, redirect_uri=LOOPBACK))


# Rule 3


@pytest.mark.parametrize("via", ["dcr", "cimd"])
def test_without_redirect_uri_the_registered_loopback_address_decides(
    logged_in_client: Client, make_app: MakeApp, via: Via
) -> None:
    app = make_app(via, LOOPBACK)
    consent_to(logged_in_client, app)

    assert_consent_screen(logged_in_client, authorize(logged_in_client, app, redirect_uri=None))


def test_without_redirect_uri_the_registered_web_address_decides(
    logged_in_client: Client, make_app: MakeApp
) -> None:
    app = make_app("dcr", WEB)
    consent_to(logged_in_client, app)

    assert_code_at_once(logged_in_client, authorize(logged_in_client, app, redirect_uri=None))


# Rule 4


def test_confidential_client_on_a_loopback_address_gets_a_code_at_once(
    logged_in_client: Client,
) -> None:
    issued = create_confidential_client("site", ["https://localhost:8443/callback"], actor="test")
    consent_to(logged_in_client, issued.client)

    assert_code_at_once(logged_in_client, authorize(logged_in_client, issued.client))


def test_admin_public_client_on_a_loopback_address_gets_a_code_at_once(
    logged_in_client: Client,
) -> None:
    app = create_public_client("tool", [LOOPBACK], login_info=False, actor="test")
    consent_to(logged_in_client, app)

    assert_code_at_once(logged_in_client, authorize(logged_in_client, app))


# Rule 5


def test_refresh_needs_no_consent_screen(
    logged_in_client: Client, make_app: MakeApp, signing_key: SigningKey
) -> None:
    app = make_app("dcr", LOOPBACK)
    tokens = obtain_tokens(logged_in_client, app, scope="login")

    renewed = refresh(logged_in_client, app, str(tokens["refresh_token"]))

    assert renewed.status_code == 200, renewed.content
    assert renewed.json()["refresh_token"] != tokens["refresh_token"]
