"""`authorization.json` against the app's `/authorize` and `/token` (#168): code + PKCE + the
`resource` binding, as the Django test client sees it.

Translation of the vector's fixtures to this app: `resources` become `Resource` rows with the
vector clients' scope as a `Scope`; each client becomes a public (DCR-style) `Client`; the "signed
in and consented user" is the owner logged in with password + TOTP who allows on the consent
screen. The OIDC login-info scope `openid` is dropped from the request: this app gives it only to
admin-registered loopback clients (ADR 0007), which is a policy of the app, not of the case.

The vector's own `settings` (kit 0.5.0): `REFRESH_REUSE_GRACE` is the kit's name for what this app
keeps as `settings.REFRESH_TOKEN_REUSE_GRACE` (30 s in production, ADR/`oauth.tokens`). The vectors
default to no grace, so a case without `settings` runs the app with the grace at 0 and one that
asks for 30 runs at 30 — the production value is not changed, only the case's setting is applied.
`reuse_after` is the seconds on the (frozen) clock between the winning refresh and the repeat."""

import re
from datetime import timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from django.test import Client

from adapters.clock import get_clock
from oauth.models import Client as OAuthClient
from oauth.models import Resource, Scope, SigningKey
from tests.conftest import FrozenClock, use_https
from tests.kit_vectors import Case, cases, check, drop_none, load

if TYPE_CHECKING:
    from django.test.client import _MonkeyPatchedWSGIResponse as Response

VECTOR = load("authorization.json")
FIXTURES = VECTOR["fixtures"]
KEYS = {"authorize", "token", "repeat_token", "refresh", "reuse_refresh", "reuse_after", "settings"}
SETTINGS_KEYS = {"REFRESH_REUSE_GRACE"}

pytestmark = pytest.mark.django_db


def error_of(response: Response, redirect: bool) -> str | None:
    if redirect:
        values = parse_qs(urlsplit(response["Location"]).query).get("error")
        return values[0] if values else None
    if response.status_code == 200:
        return None
    if response["Content-Type"].startswith("text/html"):  # the error screen names it in <code>
        found = re.search(r"<code>(\w+)</code>", response.content.decode())
        return found.group(1) if found else None
    error = response.json().get("error")
    assert isinstance(error, str) or error is None
    return error


def seed() -> None:
    for url in FIXTURES["resources"]:
        resource = Resource.objects.create(name=url, url=url)
        for name in {scope for spec in FIXTURES["clients"] for scope in spec["allowed_scopes"]}:
            Scope.objects.create(resource=resource, name=name, description=name)
    for spec in FIXTURES["clients"]:
        OAuthClient.objects.create(
            client_id=spec["client_id"],
            name=spec["client_id"],
            kind=OAuthClient.Kind.PUBLIC,
            redirect_uris=spec["redirect_uris"],
            registered_via=OAuthClient.Via.DCR,
            created_at=get_clock().now(),
        )


def authorize(client: Client, params: dict[str, str]) -> Response:
    url = "/authorize?" + urlencode(params)
    response = client.get(url)
    if response.status_code == 200 and "decision" in response.content.decode():
        response = client.post(url, {"decision": "allow"})  # the consent screen
    return response


def post_token(client: Client, form: dict[str, str]) -> Response:
    return client.post("/token", form)


@pytest.mark.parametrize("case", cases(VECTOR, KEYS))
def test_case(
    case: Case,
    logged_in_client: Client,
    signing_key: SigningKey,
    settings: Any,  # Any: pytest-django settings fixture
    frozen_clock: FrozenClock,
) -> None:
    given = case.get("settings", {})
    assert given.keys() <= SETTINGS_KEYS, f"{case['name']}: unknown setting {sorted(given)}"
    settings.REFRESH_TOKEN_REUSE_GRACE = timedelta(seconds=given.get("REFRESH_REUSE_GRACE", 0))
    check("authorization", case["name"], lambda: run(case, logged_in_client, frozen_clock))


def refresh_token_of(response: Response) -> str:
    value = response.json()["refresh_token"]
    assert isinstance(value, str)
    return value


def check_successor(api: Client, base: dict[str, str], successor: str, after: str) -> None:
    """`successor_after`: `ok` — the successor still refreshes; `invalid_grant` — it died too."""
    response = post_token(api, dict(base, refresh_token=successor))
    if after == "ok":
        assert response.status_code == 200, response.content
    else:
        assert response.status_code == 400, response.content
        assert error_of(response, False) == after


def run(case: Case, client: Client, clock: FrozenClock) -> None:
    seed()
    use_https(client)
    verifier = FIXTURES["verifier"]
    challenge = create_s256_code_challenge(verifier)
    expect = case["expect"]
    params = dict(FIXTURES["authorize"])
    params["code_challenge"] = challenge
    params = drop_none(params, case.get("authorize", {}))
    params["scope"] = " ".join(s for s in params["scope"].split() if s != "openid")
    response = authorize(client, params)
    if expect["stage"] == "authorize":
        assert response.status_code == expect["status"], response.content
        assert error_of(response, expect["redirect"]) == expect["error"]
        return
    assert response.status_code == 302, response.content
    query = parse_qs(urlsplit(response["Location"]).query)
    assert query["state"] == ["st-1"]
    form = dict(FIXTURES["token"], code=query["code"][0], code_verifier=verifier)
    form = drop_none(form, case.get("token", {}))
    api = Client(HTTP_X_FORWARDED_PROTO="https")
    response = post_token(api, form)
    if case.get("repeat_token"):
        assert response.status_code == 200, response.content
        response = post_token(api, form)
    if expect["stage"] == "token":
        assert response.status_code == expect["status"], response.content
        assert error_of(response, False) == expect["error"]
        return
    assert response.status_code == 200, response.content
    base = {
        "grant_type": "refresh_token",
        "client_id": FIXTURES["token"]["client_id"],
        "refresh_token": response.json()["refresh_token"],
        "resource": FIXTURES["token"]["resource"],
    }
    winner = None
    if case.get("reuse_refresh"):
        winner = post_token(api, base)
        assert winner.status_code == 200, winner.content
        clock.advance(case.get("reuse_after", 0))
    response = post_token(api, drop_none(base, case["refresh"]))
    assert response.status_code == expect["status"], response.content
    assert error_of(response, False) == expect["error"]
    if winner is None:
        return
    successor = refresh_token_of(winner)
    if expect.get("same_successor"):
        assert refresh_token_of(response) == successor
    if "successor_after" in expect:
        check_successor(api, base, successor, expect["successor_after"])
