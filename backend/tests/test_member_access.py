"""A resource's 「일반 사용자 허용」 (`Resource.member_access`, #231, spec #230).

A public client registered through DCR or CIMD, asking a resource set to 「모든 AI 앱까지」 for
scopes that are all `members_allowed` there, accepts members. Every
other request is as before. The path of the resource URL does not matter. `row_<n>` in a test
name is the row of the spec's rule table.
"""

import io
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import Client
from django.urls import reverse

from accounts.models import TermsDocument
from audit.models import AuditEvent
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

NOTES = "https://notes.example.com/api"
MCP_PATH = "https://notes.example.com/mcp"
CLOSED, OUR_SITES, ALL_APPS = "closed", "our_sites", "all_apps"
SELF_REGISTERED = ["dcr_client", "cimd_client"]
# Row 2: at least one scope the resource did not open (`login` is not marked here).
NOT_OPENED = ["notes.admin", "notes.read notes.admin", "login", "login notes.read"]
# Row 3: resources not set to 「모든 AI 앱까지」, each with an opened scope of the same name.
NOT_FOR_ALL_APPS = [
    (CLOSED, MCP_PATH),
    (OUR_SITES, MCP_PATH),
    (OUR_SITES, NOTES),
    (CLOSED, USERINFO_RESOURCE),
]


def open_resource(url: str, access: str = ALL_APPS) -> Resource:
    """A resource at `url` that opened `notes.read` and `notes.write` to members."""
    resource, _ = Resource.objects.get_or_create(
        url=url, defaults={"name": "Notes", "member_access": access}
    )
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


@pytest.mark.parametrize(("access", "url"), NOT_FOR_ALL_APPS)
def test_row_3_a_resource_not_set_to_all_apps_is_refused(
    member_client: Client,
    member: User,
    dcr_client: OAuthClient,
    signing_key: SigningKey,
    access: str,
    url: str,
) -> None:
    resource = open_resource(url, access)
    use_https(member_client)
    target = authorize_url(dcr_client, resource=url)
    assert redirect_error(member_client.get(target)) == "access_denied"
    with pytest.raises(RuntimeError):
        generate(dcr_client, member, "notes.read", resource)


@pytest.mark.parametrize("kind", ["confidential", "public"])
def test_row_4_a_client_the_administrator_made_follows_its_site_resource(
    member_client: Client, member: User, notes: Resource, kind: str
) -> None:
    app = admin_client(kind)
    OAuthClient.objects.filter(pk=app.pk).update(allows_members=True)  # says nothing
    use_https(member_client)
    url = authorize_url(app)
    assert redirect_error(member_client.get(url)) == "access_denied"
    with pytest.raises(RuntimeError):
        generate(app, member, "notes.read", notes)

    OAuthClient.objects.filter(pk=app.pk).update(site_resource=notes, allows_members=False)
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


# --- row 5: the old mark, and a site's client ----------------------------------------------------

BEYOND_ALL_APPS = [(NOTES, "login"), (MCP_PATH, "notes.read")]


@pytest.mark.parametrize(("resource", "scope"), BEYOND_ALL_APPS)
def test_row_5_the_old_mark_no_longer_adds_to_a_self_registered_client(
    member_client: Client, notes: Resource, dcr_client: OAuthClient, resource: str, scope: str
) -> None:
    if resource != NOTES:
        open_resource(resource, CLOSED)
    OAuthClient.objects.filter(pk=dcr_client.pk).update(allows_members=True)
    use_https(member_client)
    url = authorize_url(dcr_client, scope=scope, resource=resource)
    assert redirect_error(member_client.get(url)) == "access_denied"


@pytest.mark.parametrize(("resource", "scope"), BEYOND_ALL_APPS)
def test_row_5_a_sites_client_gets_what_a_self_registered_one_does_not(
    member_client: Client, notes: Resource, resource: str, scope: str
) -> None:
    if resource != NOTES:
        open_resource(resource, OUR_SITES)
    issued = create_confidential_client(
        "Notes web", ["https://app.example.com/callback"], actor="test"
    )
    OAuthClient.objects.filter(pk=issued.client.pk).update(site_resource=notes)
    code, verifier = obtain_authorization_code(
        member_client, issued.client, resource=resource, scope=scope
    )
    response = exchange_code(
        member_client, issued.client, code, verifier, client_secret=issued.secret
    )
    assert response.status_code == 200, response.content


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


# --- row 8: the scope closes or the resource is lowered ------------------------------------------


@pytest.mark.parametrize("change", ["scope closed", CLOSED, OUR_SITES])
def test_row_8_closing_the_scope_or_lowering_the_resource_ends_the_connection(
    member_client: Client, notes: Resource, dcr_client: OAuthClient, change: str
) -> None:
    code, verifier = obtain_authorization_code(
        member_client, dcr_client, resource=NOTES, scope="notes.read"
    )
    tokens = exchange_code(member_client, dcr_client, code, verifier).json()
    pending, pending_verifier = obtain_authorization_code(
        member_client, dcr_client, resource=NOTES, scope="notes.read"
    )
    if change == "scope closed":
        Scope.objects.filter(resource=notes, name="notes.read").update(members_allowed=False)
    else:
        call_command(
            "resources", "member-access", f"--resource={NOTES}", f"--access={change}",
            stdout=io.StringIO(),
        )  # fmt: skip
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
        "closed resource",
        "our sites only",
        "admin client",
        "two resources",
        "two scopes",
        "unknown resource",
        "no scope",
        "empty scope",
    ],
)
def test_row_10_signed_out_login_screen_of_any_other_request_has_no_social_button(
    client: Client, notes: Resource, dcr_client: OAuthClient, target: str
) -> None:
    closed = MCP_PATH
    open_resource(closed, CLOSED)
    ours = "https://notes.example.com/ours"
    open_resource(ours, OUR_SITES)
    urls = {
        "not opened": authorize_url(dcr_client, scope="notes.read notes.admin"),
        "closed resource": authorize_url(dcr_client, resource=closed),
        "our sites only": authorize_url(dcr_client, resource=ours),
        "admin client": authorize_url(admin_client("confidential")),
        "two resources": authorize_url(dcr_client) + "&" + urlencode({"resource": closed}),
        "two scopes": authorize_url(dcr_client) + "&scope=notes.admin",
        "unknown resource": authorize_url(dcr_client, resource="https://x.example.com/mcp"),
        "no scope": "/authorize?" + authorize_query(dcr_client, resource=NOTES, scope=None),
        "empty scope": authorize_url(dcr_client, scope=""),
    }
    url = urls[target]
    use_https(client)
    screen = client.get("/login", {"next": url})
    assert screen.status_code == 200
    assert "data-provider" not in screen.content.decode()
    start = client.get("/login/kakao?" + urlencode({"next": url}))
    assert start["Location"] == "/login?" + urlencode({"next": url})


# --- the value: default, command, admin, audit ----------------------------------------------------


def member_access(url: str) -> str:
    return Resource.objects.get(url=url).member_access


def set_member_access(url: str, access: str) -> str:
    out = io.StringIO()
    call_command(
        "resources", "member-access", f"--resource={url}", f"--access={access}", stdout=out
    )
    return out.getvalue()


def access_events() -> list[dict[str, str]]:
    events = AuditEvent.objects.filter(kind="resource.member_access_changed").order_by("pk")
    return [event.detail for event in events]


def test_a_resource_inserted_without_the_column_is_closed(db: None) -> None:
    """The release before this one keeps creating resources without the column."""
    with connection.cursor() as cursor:
        cursor.execute("INSERT INTO oauth_resource (name, url) VALUES (%s, %s)", ["Notes", NOTES])
    assert member_access(NOTES) == CLOSED


def test_command_turns_the_value_up_and_down_and_lists_it(db: None) -> None:
    Resource.objects.create(name="Notes", url=NOTES)
    listed = io.StringIO()
    call_command("resources", "list", stdout=listed)
    assert f"{NOTES}\tEdDSA\tclosed" in listed.getvalue()

    assert "all_apps" in set_member_access(NOTES, ALL_APPS)
    assert member_access(NOTES) == ALL_APPS
    listed = io.StringIO()
    call_command("resources", "list", stdout=listed)
    assert f"{NOTES}\tEdDSA\tall_apps" in listed.getvalue()

    set_member_access(NOTES, OUR_SITES)
    set_member_access(NOTES, CLOSED)
    assert member_access(NOTES) == CLOSED
    assert access_events() == [
        {"resource": NOTES, "member_access": ALL_APPS, "previous": CLOSED},
        {"resource": NOTES, "member_access": OUR_SITES, "previous": ALL_APPS},
        {"resource": NOTES, "member_access": CLOSED, "previous": OUR_SITES},
    ]


def test_command_setting_the_current_value_records_no_audit(db: None) -> None:
    Resource.objects.create(name="Notes", url=NOTES)
    set_member_access(NOTES, ALL_APPS)
    assert ALL_APPS in set_member_access(NOTES, ALL_APPS)
    assert access_events() == [{"resource": NOTES, "member_access": ALL_APPS, "previous": CLOSED}]


@pytest.mark.parametrize(
    ("url", "access"),
    [
        (NOTES, "everyone"),
        ("https://unknown.example.com/api", ALL_APPS),
        (USERINFO_RESOURCE, ALL_APPS),
        (USERINFO_RESOURCE, OUR_SITES),
    ],
)
def test_command_refuses(db: None, url: str, access: str) -> None:
    Resource.objects.create(name="Notes", url=NOTES)
    with pytest.raises(CommandError):
        set_member_access(url, access)
    assert set(Resource.objects.values_list("member_access", flat=True)) == {CLOSED}
    assert access_events() == []


def admin_form(url: str, access: str) -> dict[str, str]:
    """The resource admin form with no scopes of its own."""
    return {
        "name": "Notes",
        "url": url,
        "member_access": access,
        "scopes-TOTAL_FORMS": "0",
        "scopes-INITIAL_FORMS": "0",
        "scopes-MIN_NUM_FORMS": "0",
        "scopes-MAX_NUM_FORMS": "1000",
    }


def test_admin_chooses_the_value_and_records_it(logged_in_client: Client) -> None:
    add = reverse("admin:oauth_resource_add")
    assert "사이트 리소스가 이어져 있고" in logged_in_client.get(add).content.decode()

    assert logged_in_client.post(add, admin_form(NOTES, ALL_APPS)).status_code == 302
    created = Resource.objects.get(url=NOTES)
    change = reverse("admin:oauth_resource_change", args=[created.pk])
    assert logged_in_client.post(change, admin_form(NOTES, ALL_APPS)).status_code == 302
    assert logged_in_client.post(change, admin_form(NOTES, CLOSED)).status_code == 302
    assert member_access(NOTES) == CLOSED
    assert access_events() == [
        {"resource": NOTES, "member_access": ALL_APPS, "previous": CLOSED},
        {"resource": NOTES, "member_access": CLOSED, "previous": ALL_APPS},
    ]


def test_admin_cannot_turn_the_login_info_resource_on(logged_in_client: Client) -> None:
    resource = Resource.objects.get(url=USERINFO_RESOURCE)
    change = reverse("admin:oauth_resource_change", args=[resource.pk])
    refused = logged_in_client.post(change, admin_form(USERINFO_RESOURCE, ALL_APPS))
    assert refused.status_code == 200  # the form again, with the error
    assert "로그인 정보용 내부 리소스" in refused.content.decode()
    assert member_access(USERINFO_RESOURCE) == CLOSED
    assert access_events() == []
