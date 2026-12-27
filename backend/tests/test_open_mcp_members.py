"""Members through any app that registered itself (#231, spec #230).

A public client registered through DCR or CIMD, asking an MCP resource (path exactly `/mcp`) for
scopes that are all `members_allowed` there, accepts members without `allows_members`. Every
other request is as before. `row_<n>` in a test name is the row of the spec's rule table.
"""

from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from django.contrib.auth.models import User
from django.test import Client

from accounts.models import TermsDocument
from oauth.models import Client as OAuthClient
from oauth.models import Resource, Scope, SigningKey
from oauth.tokens import SandcorpTokenGenerator
from services.confidential_clients import create_confidential_client
from services.machine_clients import create_machine_client
from services.oidc import USERINFO_RESOURCE
from services.public_clients import create_public_client
from tests.conftest import (
    PKCE_VERIFIER,
    FakeProviders,
    authorize_query,
    ensure_terms_documents,
    exchange_code,
    make_member,
    obtain_authorization_code,
    refresh,
    use_https,
)
from tests.fake_authenticator import FakeAuthenticator
from tests.test_members import redirect_error
from tests.test_oidc import unverified
from tests.test_owner_social import OWNER_KAKAO_ID, link_owner_kakao
from tests.test_passkeys import owner_passkey, sign_in  # noqa: F401  (owner_passkey: fixture)
from tests.test_social_login import kakao_login, kakao_user, session_user

pytestmark = pytest.mark.django_db

NOTES = "https://notes.example.com/mcp"
SELF_REGISTERED = ["dcr_client", "cimd_client"]
# Row 2: at least one scope the resource did not open (`login` is not marked here).
NOT_OPENED = ["notes.admin", "notes.read notes.admin", "login", "login notes.read"]
# Row 3: resources that are not MCP, each with an opened scope of the same name.
NOT_MCP = [
    "https://notes.example.com/api",
    "https://notes.example.com/mcp/",
    "https://notes.example.com/v1/mcp",
    USERINFO_RESOURCE,
]


def open_resource(url: str) -> Resource:
    """A resource at `url` that opened `notes.read` and `notes.write` to members."""
    resource, _ = Resource.objects.get_or_create(url=url, defaults={"name": "Notes"})
    for name, description in (("notes.read", "노트 읽기"), ("notes.write", "노트 쓰기")):
        Scope.objects.create(
            resource=resource, name=name, description=description, members_allowed=True
        )
    return resource


@pytest.fixture
def notes(db: None, signing_key: SigningKey) -> Resource:
    resource = open_resource(NOTES)
    for name in ("notes.admin", "login"):  # not opened
        Scope.objects.create(resource=resource, name=name, description=name)
    return resource


def authorize_url(app: OAuthClient, scope: str = "notes.read", resource: str = NOTES) -> str:
    return "/authorize?" + authorize_query(app, scope=scope, resource=resource)


def generate(
    app: OAuthClient, user: User, scope: str, resource: Resource, *, via_social: bool = False
) -> str:
    """The token generator on its own (no /authorize or /token in front)."""
    signed = SandcorpTokenGenerator().generate(
        "authorization_code", app, user, scope, resource=resource, via_social=via_social
    )
    return str(signed["access_token"])


def admin_client(kind: str) -> OAuthClient:
    """A client the administrator made: confidential, public (loopback) or machine."""
    if kind == "confidential":
        return create_confidential_client(
            "Notes web", ["https://app.example.com/callback"], actor="test"
        ).client
    if kind == "public":
        return create_public_client(
            "Notes desktop", ["http://127.0.0.1:5123/callback"], login_info=False, actor="test"
        )
    return create_machine_client("Notes batch", NOTES, ["notes.read"], actor="test").client


# --- row 1: the new rule ---------------------------------------------------------------------


@pytest.mark.parametrize("app_fixture", SELF_REGISTERED)
def test_row_1_member_connects_from_consent_to_refresh(
    member_client: Client,
    member: User,
    notes: Resource,
    request: pytest.FixtureRequest,
    app_fixture: str,
) -> None:
    app: OAuthClient = request.getfixturevalue(app_fixture)
    assert not app.allows_members
    use_https(member_client)
    url = authorize_url(app, scope="notes.read notes.write")

    consent = member_client.get(url)
    assert consent.status_code == 200, consent.headers.get("Location")
    page = consent.content.decode()
    assert app.name in page
    assert "노트 읽기" in page and "노트 쓰기" in page
    assert urlsplit(app.redirect_uris[0]).netloc in page

    allowed = member_client.post(url, {"decision": "allow"})
    assert allowed.status_code == 302, allowed.content
    code = parse_qs(urlsplit(allowed["Location"]).query)["code"][0]
    exchanged = exchange_code(member_client, app, code, PKCE_VERIFIER)
    assert exchanged.status_code == 200, exchanged.content
    tokens = exchanged.json()
    claims = unverified(tokens["access_token"])
    assert (claims["sub"], claims["acct"], claims["aud"]) == (member.username, "member", NOTES)
    assert claims["scope"] == "notes.read notes.write"

    refreshed = refresh(member_client, app, tokens["refresh_token"])
    assert refreshed.status_code == 200, refreshed.content
    again = unverified(refreshed.json()["access_token"])
    assert (again["acct"], again["scope"]) == ("member", "notes.read notes.write")


@pytest.mark.parametrize("app_fixture", SELF_REGISTERED)
def test_row_1_token_generator_signs(
    member: User, notes: Resource, request: pytest.FixtureRequest, app_fixture: str
) -> None:
    app: OAuthClient = request.getfixturevalue(app_fixture)
    assert unverified(generate(app, member, "notes.read", notes))["acct"] == "member"


# --- rows 2-4: everything else is as before ---------------------------------------------------


@pytest.mark.parametrize("scope", NOT_OPENED)
@pytest.mark.parametrize("app_fixture", SELF_REGISTERED)
def test_row_2_one_scope_that_is_not_opened_is_refused(
    member_client: Client,
    member: User,
    notes: Resource,
    request: pytest.FixtureRequest,
    app_fixture: str,
    scope: str,
) -> None:
    app: OAuthClient = request.getfixturevalue(app_fixture)
    use_https(member_client)
    url = authorize_url(app, scope=scope)
    assert redirect_error(member_client.get(url)) == "access_denied"
    assert redirect_error(member_client.post(url, {"decision": "allow"})) == "access_denied"
    with pytest.raises(RuntimeError):
        generate(app, member, scope, notes)


@pytest.mark.parametrize("url", NOT_MCP)
def test_row_3_a_resource_that_is_not_mcp_is_refused(
    member_client: Client, member: User, dcr_client: OAuthClient, signing_key: SigningKey, url: str
) -> None:
    resource = open_resource(url)
    use_https(member_client)
    target = authorize_url(dcr_client, resource=url)
    assert redirect_error(member_client.get(target)) == "access_denied"
    with pytest.raises(RuntimeError):
        generate(dcr_client, member, "notes.read", resource)


@pytest.mark.parametrize("kind", ["confidential", "public"])
def test_row_4_a_client_the_administrator_made_follows_allows_members(
    member_client: Client, member: User, notes: Resource, kind: str
) -> None:
    app = admin_client(kind)
    use_https(member_client)
    url = authorize_url(app)
    assert redirect_error(member_client.get(url)) == "access_denied"
    with pytest.raises(RuntimeError):
        generate(app, member, "notes.read", notes)

    OAuthClient.objects.filter(pk=app.pk).update(allows_members=True)
    app.refresh_from_db()
    assert member_client.get(url).status_code == 200  # the consent screen
    assert generate(app, member, "notes.read", notes)


def test_row_4_a_machine_client_gets_nothing_for_a_member(
    member_client: Client, member: User, notes: Resource
) -> None:
    app = admin_client("machine")
    use_https(member_client)
    query = {"response_type": "code", "client_id": app.client_id, "resource": NOTES}
    url = "/authorize?" + urlencode(query | {"scope": "notes.read"})  # it has no redirect URI
    refused = member_client.get(url)
    assert refused.status_code == 400 and "Location" not in refused
    with pytest.raises(RuntimeError):
        generate(app, member, "notes.read", notes)


# --- row 5: a client that allows members --------------------------------------------------------


@pytest.mark.parametrize(
    ("resource", "scope"), [(NOTES, "login"), ("https://notes.example.com/api", "notes.read")]
)
def test_row_5_a_client_that_allows_members_is_as_before(
    member_client: Client, notes: Resource, dcr_client: OAuthClient, resource: str, scope: str
) -> None:
    if resource != NOTES:
        open_resource(resource)
    OAuthClient.objects.filter(pk=dcr_client.pk).update(allows_members=True)
    code, verifier = obtain_authorization_code(
        member_client, dcr_client, resource=resource, scope=scope
    )
    assert exchange_code(member_client, dcr_client, code, verifier).status_code == 200


# --- row 6: what stops a member stops here too ---------------------------------------------------


def test_row_6_an_inactive_client_gets_nothing(
    member_client: Client, member: User, notes: Resource, dcr_client: OAuthClient
) -> None:
    OAuthClient.objects.filter(pk=dcr_client.pk).update(active=False)
    use_https(member_client)
    refused = member_client.get(authorize_url(dcr_client))
    assert refused.status_code == 400 and "Location" not in refused
    exchanged = exchange_code(member_client, dcr_client, "a-code", PKCE_VERIFIER)
    assert exchanged.json()["error"] == "invalid_client"


def test_row_6_an_inactive_account_gets_nothing(
    member_client: Client, member: User, notes: Resource, dcr_client: OAuthClient
) -> None:
    User.objects.filter(pk=member.pk).update(is_active=False)
    use_https(member_client)
    assert member_client.get(authorize_url(dcr_client))["Location"].startswith("/login?")
    with pytest.raises(RuntimeError):
        generate(dcr_client, member, "notes.read", notes)


def test_row_6_a_connected_member_who_is_deactivated_loses_the_tokens(
    member_client: Client, member: User, notes: Resource, dcr_client: OAuthClient
) -> None:
    code, verifier = obtain_authorization_code(
        member_client, dcr_client, resource=NOTES, scope="notes.read"
    )
    User.objects.filter(pk=member.pk).update(is_active=False)
    exchanged = exchange_code(member_client, dcr_client, code, verifier)
    assert (exchanged.status_code, exchanged.json()["error"]) == (400, "invalid_grant")


def test_row_6_a_member_behind_on_the_terms_agrees_first(
    client: Client, notes: Resource, dcr_client: OAuthClient
) -> None:
    pending = make_member("google", "1", agreed=False)
    client.force_login(pending)
    use_https(client)
    url = authorize_url(dcr_client)
    assert client.get(url)["Location"] == "/terms?" + urlencode({"next": url})
    with pytest.raises(RuntimeError):
        generate(dcr_client, pending, "notes.read", notes)


# --- row 7: the owner ----------------------------------------------------------------------------


def test_row_7_owner_password_session_is_as_before(
    logged_in_client: Client, notes: Resource, dcr_client: OAuthClient
) -> None:
    code, verifier = obtain_authorization_code(
        logged_in_client, dcr_client, resource=NOTES, scope="notes.read"
    )
    exchanged = exchange_code(logged_in_client, dcr_client, code, verifier)
    claims = unverified(exchanged.json()["access_token"])
    assert "acct" not in claims and "amr" not in claims


def assert_step_up(client: Client, url: str) -> None:
    """A weak owner session (social, or passkey with the switch off) at `url`: one hop to
    /login, which stays (no social button to come round again), and no code either way."""
    use_https(client)
    step_up = client.get(url)
    assert step_up.status_code == 302
    assert step_up["Location"] == "/login?" + urlencode({"next": url})
    screen = client.get(step_up["Location"])
    assert screen.status_code == 200
    assert "data-provider" not in screen.content.decode()
    assert client.post(url, {"decision": "allow"})["Location"] == step_up["Location"]


@pytest.mark.parametrize("app_fixture", SELF_REGISTERED)
def test_row_7_owner_social_session_needs_step_up(
    logged_in_client: Client,
    owner: User,
    notes: Resource,
    fake_providers: FakeProviders,
    request: pytest.FixtureRequest,
    app_fixture: str,
) -> None:
    app: OAuthClient = request.getfixturevalue(app_fixture)
    link_owner_kakao(owner)
    logged_in_client.post("/logout")
    use_https(logged_in_client)
    kakao_login(logged_in_client, fake_providers, "", kakao_user(OWNER_KAKAO_ID))  # no app
    assert session_user(logged_in_client) == owner

    assert_step_up(logged_in_client, authorize_url(app))
    with pytest.raises(RuntimeError):
        generate(app, owner, "notes.read", notes, via_social=True)


@pytest.mark.parametrize("app_fixture", SELF_REGISTERED)
def test_row_7_owner_taking_the_social_button_is_sent_to_step_up_not_round(
    logged_in_client: Client,
    owner: User,
    notes: Resource,
    fake_providers: FakeProviders,
    request: pytest.FixtureRequest,
    app_fixture: str,
) -> None:
    app: OAuthClient = request.getfixturevalue(app_fixture)
    link_owner_kakao(owner)
    logged_in_client.post("/logout")
    use_https(logged_in_client)
    url = authorize_url(app)

    to_login = logged_in_client.get(url)["Location"]
    assert 'data-provider="kakao"' in logged_in_client.get(to_login).content.decode()
    back = kakao_login(logged_in_client, fake_providers, url, kakao_user(OWNER_KAKAO_ID))
    assert back["Location"] == url and session_user(logged_in_client) == owner
    assert_step_up(logged_in_client, url)


@pytest.mark.parametrize("switch_on", [True, False])
def test_row_7_owner_passkey_session_is_as_before(
    client: Client,
    notes: Resource,
    dcr_client: OAuthClient,
    owner_passkey: object,  # noqa: F811
    fake_authenticator: FakeAuthenticator,
    switch_on: bool,
) -> None:
    OAuthClient.objects.filter(pk=dcr_client.pk).update(passkey_step_up=switch_on)
    use_https(client)
    assert sign_in(client, fake_authenticator).status_code == 200

    if not switch_on:  # weak for this app: the opened scopes do not widen the owner
        assert_step_up(client, authorize_url(dcr_client))
        return
    code, verifier = obtain_authorization_code(
        client, dcr_client, resource=NOTES, scope="notes.read"
    )
    claims = unverified(exchange_code(client, dcr_client, code, verifier).json()["access_token"])
    assert claims["amr"] == ["pop"] and "acct" not in claims


# --- row 8: the scope closes ---------------------------------------------------------------------


def test_row_8_closing_the_scope_ends_the_connection(
    member_client: Client, notes: Resource, dcr_client: OAuthClient
) -> None:
    code, verifier = obtain_authorization_code(
        member_client, dcr_client, resource=NOTES, scope="notes.read"
    )
    tokens = exchange_code(member_client, dcr_client, code, verifier).json()
    pending, pending_verifier = obtain_authorization_code(
        member_client, dcr_client, resource=NOTES, scope="notes.read"
    )
    Scope.objects.filter(resource=notes, name="notes.read").update(members_allowed=False)
    exchanged = exchange_code(member_client, dcr_client, pending, pending_verifier)
    assert (exchanged.status_code, exchanged.json()["error"]) == (400, "invalid_grant")
    refreshed = refresh(member_client, dcr_client, tokens["refresh_token"])
    assert (refreshed.status_code, refreshed.json()["error"]) == (400, "invalid_grant")


# --- rows 9 and 10: signed out -------------------------------------------------------------------


@pytest.mark.parametrize("app_fixture", SELF_REGISTERED)
def test_row_9_signed_out_person_signs_up_and_reaches_consent(
    client: Client,
    notes: Resource,
    fake_providers: FakeProviders,
    request: pytest.FixtureRequest,
    app_fixture: str,
) -> None:
    app: OAuthClient = request.getfixturevalue(app_fixture)
    ensure_terms_documents()
    use_https(client)
    url = authorize_url(app)

    to_login = client.get(url)["Location"]
    assert to_login == "/login?" + urlencode({"next": url})
    screen = client.get(to_login).content.decode()
    assert 'data-provider="kakao"' in screen and 'data-provider="google"' in screen
    signed_up = kakao_login(client, fake_providers, url, kakao_user())
    terms = "/terms?" + urlencode({"next": url})
    assert signed_up["Location"] == terms
    documents = [str(d.pk) for d in TermsDocument.objects.all()]
    agreed = client.post(terms, {"document": documents, "age_14": "on", "next": url})
    assert agreed["Location"] == url
    consent = client.get(url)
    assert consent.status_code == 200
    assert app.name in consent.content.decode()


@pytest.mark.parametrize(
    "target",
    [
        "not opened",
        "not mcp",
        "admin client",
        "two resources",
        "two scopes",
        "unknown resource",
        "no scope",
    ],
)
def test_row_10_signed_out_login_screen_of_any_other_request_has_no_social_button(
    client: Client, notes: Resource, dcr_client: OAuthClient, target: str
) -> None:
    api = "https://notes.example.com/api"
    open_resource(api)
    urls = {
        "not opened": authorize_url(dcr_client, scope="notes.read notes.admin"),
        "not mcp": authorize_url(dcr_client, resource=api),
        "admin client": authorize_url(admin_client("confidential")),
        "two resources": authorize_url(dcr_client) + "&" + urlencode({"resource": api}),
        "two scopes": authorize_url(dcr_client) + "&scope=notes.admin",
        "unknown resource": authorize_url(dcr_client, resource="https://x.example.com/mcp"),
        "no scope": "/authorize?" + authorize_query(dcr_client, resource=NOTES, scope=None),
    }
    url = urls[target]
    use_https(client)
    screen = client.get("/login", {"next": url})
    assert screen.status_code == 200
    assert "data-provider" not in screen.content.decode()
    start = client.get("/login/kakao?" + urlencode({"next": url}))
    assert start["Location"] == "/login?" + urlencode({"next": url})
