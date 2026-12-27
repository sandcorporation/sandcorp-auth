"""Who gets a code or a token for a member, and the owner's weak session, by the resource's
「일반 사용자 허용」 and the client's site resource (#236, spec #233).

`row_<n>` in a test name is the row of the spec's rule table. Each row is looked at through
`/authorize`, the code exchange, the refresh and the token generator.
"""

from dataclasses import dataclass, replace
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from django.contrib.auth.models import User
from django.test import Client

from adapters.clock import get_clock
from oauth.models import AuthorizationCode, Consent, Resource, Scope, SigningKey
from oauth.models import Client as OAuthClient
from oauth.tokens import SandcorpTokenGenerator
from services.machine_clients import create_machine_client
from services.members import client_accepts_members, set_resource_member_access
from services.oidc import USERINFO_RESOURCE
from services.site_resources import set_site_resource
from services.step_up import member_level
from tests.conftest import (
    PKCE_VERIFIER,
    FakeProviders,
    authorize_query,
    closed_confidential_client,
    closed_public_client,
    ensure_terms_documents,
    exchange_code,
    refresh,
    use_https,
    without_a_site,
)
from tests.test_members import redirect_error
from tests.test_oidc import unverified, userinfo, verify_id_token
from tests.test_owner_social import OWNER_KAKAO_ID, link_owner_kakao
from tests.test_social_login import kakao_login, kakao_user, session_user
from tests.test_terms import agree, terms_redirect

pytestmark = pytest.mark.django_db

SHOP = "https://shop.example.com/api"  # the site's resource
NOTES = "https://notes.example.com/api"  # another resource the site asks for
CALLBACK = "https://shop.example.com/callback"
LOOPBACK = "http://127.0.0.1:5123/callback"
CLOSED, OUR_SITES, ALL_APPS = "closed", "our_sites", "all_apps"
UNLINKED = None


@dataclass(frozen=True)
class State:
    """The settings an operator changes: the client's site resource (`UNLINKED`, or linked to
    `SHOP` with this value), the value of `NOTES` and whether `NOTES` opens `read`."""

    site: str | None = OUR_SITES
    notes: str = OUR_SITES
    opened: bool = True


@dataclass(frozen=True)
class Case:
    name: str
    kind: str  # confidential | public | dcr | cimd
    asks: str | None  # the `resource` parameter
    scope: str
    open: State  # accepted
    shut: State  # refused

    def __str__(self) -> str:
        return f"{self.name}-{self.kind}"


def admin_rows(kind: str) -> list[Case]:
    """Rows 1-3: a client the administrator registered."""
    linked = State()
    rows = [
        Case(
            f"row_1-{how}-{site}-to-{shut.site}",
            kind,
            asks,
            "openid",
            replace(linked, site=site),
            shut,
        )
        for how, asks in (("no-resource", None), ("internal-resource", USERINFO_RESOURCE))
        for site, shut in ((OUR_SITES, State(site=CLOSED)), (ALL_APPS, State(site=CLOSED)))
    ]
    rows += [
        Case("row_2-asked-closed", kind, NOTES, "login", linked, State(notes=CLOSED)),
        Case("row_2-site-closed", kind, NOTES, "login", linked, State(site=CLOSED)),
        Case("row_2-all-apps", kind, NOTES, "read", State(ALL_APPS, ALL_APPS), State(notes=CLOSED)),
    ]
    return rows


ADMIN_CASES = [case for kind in ("confidential", "public") for case in admin_rows(kind)]
SELF_REGISTERED_CASES = [
    Case(f"row_4-{name}", kind, NOTES, "read", State(UNLINKED, ALL_APPS), shut)
    for kind in ("dcr", "cimd")
    for name, shut in (
        ("our-sites", State(UNLINKED, OUR_SITES)),
        ("closed", State(UNLINKED, CLOSED)),
        ("scope-closed", State(UNLINKED, ALL_APPS, opened=False)),
    )
]
CASES = ADMIN_CASES + SELF_REGISTERED_CASES


def a_resource(url: str) -> Resource:
    """`read` open to members, `login` and `admin` not marked."""
    resource = Resource.objects.create(name=url, url=url)
    for name in ("read", "login", "admin"):
        Scope.objects.create(
            resource=resource, name=name, description=name, members_allowed=name == "read"
        )
    return resource


@pytest.fixture(autouse=True)
def resources(db: None, signing_key: SigningKey) -> None:
    a_resource(SHOP)
    a_resource(NOTES)


@dataclass(frozen=True)
class App:
    row: OAuthClient
    secret: str = ""

    def fresh(self) -> OAuthClient:
        return OAuthClient.objects.get(pk=self.row.pk)


def make_app(request: pytest.FixtureRequest, kind: str, name: str = "Shop") -> App:
    if kind == "confidential":
        issued = closed_confidential_client(name, [CALLBACK], actor="test")
        return App(issued.client, issued.secret)
    if kind == "public":
        return App(closed_public_client(name, [LOOPBACK], login_info=True, actor="test"))
    return App(request.getfixturevalue(f"{kind}_client"))


def arrange(app: App, state: State) -> None:
    """Put `state` in place."""
    shop = Resource.objects.get(url=SHOP)
    if state.site is not None:
        Resource.objects.filter(pk=shop.pk).update(member_access=state.site)
    Resource.objects.filter(url=NOTES).update(member_access=state.notes)
    Scope.objects.filter(resource__url=NOTES, name="read").update(members_allowed=state.opened)
    OAuthClient.objects.filter(pk=app.row.pk).update(
        site_resource=None if state.site is None else shop
    )


def request_url(app: App, asks: str | None, scope: str) -> str:
    return "/authorize?" + authorize_query(app.row, resource=asks, scope=scope)


def code_for(browser: Client, url: str) -> str:
    """The code `/authorize` gives the signed-in browser, allowing on the consent screen."""
    use_https(browser)
    response = browser.get(url)
    if response.status_code == 200:
        response = browser.post(url, {"decision": "allow"})
    assert response.status_code == 302, response.content
    query = parse_qs(urlsplit(response["Location"]).query)
    assert "code" in query, response["Location"]
    return query["code"][0]


def secret_of(app: App) -> dict[str, str]:
    return {"client_secret": app.secret} if app.secret else {}


def exchange(browser: Client, app: App, code: str) -> dict[str, str]:
    response = exchange_code(browser, app.row, code, PKCE_VERIFIER, **secret_of(app))
    assert response.status_code == 200, response.content
    tokens: dict[str, str] = response.json()
    return tokens


def assert_invalid_grant_at_exchange(browser: Client, app: App, code: str) -> None:
    response = exchange_code(browser, app.row, code, PKCE_VERIFIER, **secret_of(app))
    assert (response.status_code, response.json()["error"]) == (400, "invalid_grant")


def assert_invalid_grant_at_refresh(browser: Client, app: App, token: str) -> None:
    response = refresh(browser, app.row, token, **secret_of(app))
    assert (response.status_code, response.json()["error"]) == (400, "invalid_grant")


def resource_of(asks: str | None) -> Resource:
    return Resource.objects.get(url=asks or USERINFO_RESOURCE)


def generate(
    app: OAuthClient, user: User, scope: str, resource: Resource, *, via_social: bool = False
) -> str:
    """The token generator on its own (no /authorize or /token in front). An ID token
    (`openid`) needs the login time."""
    signed = SandcorpTokenGenerator().generate(
        "authorization_code",
        app,
        user,
        scope,
        resource=resource,
        via_social=via_social,
        auth_time=get_clock().now(),
    )
    return str(signed["access_token"])


# --- a member, rows 1-4 --------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=str)
def test_a_member_is_accepted(
    member_client: Client, member: User, request: pytest.FixtureRequest, case: Case
) -> None:
    app = make_app(request, case.kind)
    arrange(app, case.open)
    url = request_url(app, case.asks, case.scope)

    tokens = exchange(member_client, app, code_for(member_client, url))
    again = refresh(member_client, app.row, tokens["refresh_token"], **secret_of(app))
    assert again.status_code == 200, again.content
    claims = unverified(again.json()["access_token"])
    assert (claims["acct"], claims["sub"]) == ("member", member.username)
    assert claims["aud"] == (case.asks or USERINFO_RESOURCE)
    signed = generate(app.fresh(), member, case.scope, resource_of(case.asks))
    assert unverified(signed)["acct"] == "member"


@pytest.mark.parametrize("case", CASES, ids=str)
def test_a_member_is_refused_at_authorize_and_by_the_generator(
    member_client: Client, member: User, request: pytest.FixtureRequest, case: Case
) -> None:
    app = make_app(request, case.kind)
    arrange(app, case.shut)
    use_https(member_client)
    url = request_url(app, case.asks, case.scope)

    assert redirect_error(member_client.get(url)) == "access_denied"
    assert redirect_error(member_client.post(url, {"decision": "allow"})) == "access_denied"
    assert not Consent.objects.exists() and not AuthorizationCode.objects.exists()
    with pytest.raises(RuntimeError):
        generate(app.fresh(), member, case.scope, resource_of(case.asks))


@pytest.mark.parametrize("case", CASES, ids=str)
def test_a_change_after_the_connection_ends_it_at_the_exchange_and_the_refresh(
    member_client: Client, request: pytest.FixtureRequest, case: Case
) -> None:
    app = make_app(request, case.kind)
    arrange(app, case.open)
    url = request_url(app, case.asks, case.scope)
    tokens = exchange(member_client, app, code_for(member_client, url))
    code = code_for(member_client, url)

    arrange(app, case.shut)

    assert_invalid_grant_at_exchange(member_client, app, code)
    assert_invalid_grant_at_refresh(member_client, app, tokens["refresh_token"])


@pytest.mark.parametrize("kind", ["dcr", "cimd"])
def test_row_4_a_scope_that_is_not_opened_is_refused(
    member_client: Client, member: User, request: pytest.FixtureRequest, kind: str
) -> None:
    app = make_app(request, kind)
    arrange(app, State(UNLINKED, ALL_APPS))
    use_https(member_client)
    for scope in ("login", "read admin"):
        url = request_url(app, NOTES, scope)
        assert redirect_error(member_client.get(url)) == "access_denied"


def test_row_5_a_machine_client_gets_nothing_for_a_member(
    member_client: Client, member: User
) -> None:
    Resource.objects.update(member_access=ALL_APPS)
    issued = create_machine_client("Batch", NOTES, ["read"], actor="test")
    app = App(issued.client, issued.secret)
    use_https(member_client)
    query = {"response_type": "code", "client_id": app.row.client_id, "resource": NOTES}
    refused = member_client.get("/authorize?" + urlencode(query | {"scope": "read"}))
    assert refused.status_code == 400 and "Location" not in refused

    form = {"client_id": app.row.client_id, "client_secret": app.secret}
    for grant in (
        {"grant_type": "authorization_code", "code": "a-code", "code_verifier": PKCE_VERIFIER},
        {"grant_type": "refresh_token", "refresh_token": "a-token"},
    ):
        response = member_client.post("/token", form | grant)
        assert response.json()["error"] == "unauthorized_client", response.content
    with pytest.raises(RuntimeError):
        generate(app.fresh(), member, "read", resource_of(NOTES))


# --- the owner -----------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["confidential", "public", "dcr", "cimd"])
def test_row_6_the_owner_with_password_and_totp_is_as_before(
    logged_in_client: Client, owner: User, request: pytest.FixtureRequest, kind: str
) -> None:
    app = make_app(request, kind)
    # A client of the administrator stays linked, so its site is closed instead.
    arrange(app, State(CLOSED if kind in ("confidential", "public") else UNLINKED, CLOSED))
    url = request_url(app, NOTES, "admin")

    tokens = exchange(logged_in_client, app, code_for(logged_in_client, url))
    again = refresh(logged_in_client, app.row, tokens["refresh_token"], **secret_of(app))
    assert again.status_code == 200, again.content
    claims = unverified(again.json()["access_token"])
    assert "acct" not in claims and "amr" not in claims
    assert generate(app.fresh(), owner, "admin", resource_of(NOTES))


@pytest.fixture
def weak_client(logged_in_client: Client, owner: User) -> Client:
    """The owner (TOTP enrolled) signed in without password + TOTP or a passkey, as a social
    login leaves the session."""
    logged_in_client.logout()
    logged_in_client.force_login(owner)
    return logged_in_client


def assert_steps_up(browser: Client, url: str) -> None:
    use_https(browser)
    for response in (browser.get(url), browser.post(url, {"decision": "allow"})):
        assert response.status_code == 302, response.content
        assert response["Location"] == "/login?" + urlencode({"next": url})


@pytest.mark.parametrize("case", ADMIN_CASES, ids=str)
def test_row_7_a_weak_owner_session_is_accepted_where_a_member_is(
    weak_client: Client, owner: User, request: pytest.FixtureRequest, case: Case
) -> None:
    app = make_app(request, case.kind)
    arrange(app, case.open)
    url = request_url(app, case.asks, case.scope)

    tokens = exchange(weak_client, app, code_for(weak_client, url))
    again = refresh(weak_client, app.row, tokens["refresh_token"], **secret_of(app))
    assert again.status_code == 200, again.content
    claims = unverified(again.json()["access_token"])
    assert claims["sub"] == owner.username and "acct" not in claims
    assert claims["amr"] == ["fed"]
    signed = generate(app.fresh(), owner, case.scope, resource_of(case.asks), via_social=True)
    assert unverified(signed)["amr"] == ["fed"]


@pytest.mark.parametrize("case", ADMIN_CASES, ids=str)
def test_row_7_a_weak_owner_session_steps_up_where_a_member_is_refused(
    weak_client: Client, owner: User, request: pytest.FixtureRequest, case: Case
) -> None:
    app = make_app(request, case.kind)
    arrange(app, case.shut)
    url = request_url(app, case.asks, case.scope)

    assert_steps_up(weak_client, url)
    assert not AuthorizationCode.objects.exists()
    with pytest.raises(RuntimeError):
        generate(app.fresh(), owner, case.scope, resource_of(case.asks), via_social=True)


@pytest.mark.parametrize("case", ADMIN_CASES, ids=str)
def test_row_7_a_change_ends_the_weak_owner_connection_at_the_exchange_and_the_refresh(
    weak_client: Client, request: pytest.FixtureRequest, case: Case
) -> None:
    app = make_app(request, case.kind)
    arrange(app, case.open)
    url = request_url(app, case.asks, case.scope)
    tokens = exchange(weak_client, app, code_for(weak_client, url))
    code = code_for(weak_client, url)

    arrange(app, case.shut)

    assert_invalid_grant_at_exchange(weak_client, app, code)
    assert_invalid_grant_at_refresh(weak_client, app, tokens["refresh_token"])


@pytest.mark.parametrize("kind", ["confidential", "public"])
def test_row_7_a_scope_no_member_may_hold_steps_up(
    weak_client: Client, owner: User, request: pytest.FixtureRequest, kind: str
) -> None:
    app = make_app(request, kind)
    arrange(app, State(ALL_APPS, ALL_APPS))
    assert_steps_up(weak_client, request_url(app, NOTES, "admin"))
    with pytest.raises(RuntimeError):
        generate(app.fresh(), owner, "admin", resource_of(NOTES), via_social=True)


@pytest.mark.parametrize("kind", ["dcr", "cimd"])
def test_row_8_a_weak_owner_session_always_steps_up_for_a_self_registered_client(
    weak_client: Client, owner: User, request: pytest.FixtureRequest, kind: str
) -> None:
    app = make_app(request, kind)
    arrange(app, State(UNLINKED, ALL_APPS))
    assert_steps_up(weak_client, request_url(app, NOTES, "read"))
    assert not AuthorizationCode.objects.exists()
    with pytest.raises(RuntimeError):
        generate(app.fresh(), owner, "read", resource_of(NOTES), via_social=True)


def test_row_8_a_weak_owner_code_or_refresh_token_of_a_self_registered_client_is_refused(
    weak_client: Client, request: pytest.FixtureRequest
) -> None:
    """One issued before this rule: made with an administrator's client, which then counts as
    self-registered."""
    app = make_app(request, "confidential")
    arrange(app, State(ALL_APPS, ALL_APPS))
    url = request_url(app, NOTES, "read")
    tokens = exchange(weak_client, app, code_for(weak_client, url))
    code = code_for(weak_client, url)

    OAuthClient.objects.filter(pk=app.row.pk).update(registered_via="dcr", site_resource=None)

    assert_invalid_grant_at_exchange(weak_client, app, code)
    assert_invalid_grant_at_refresh(weak_client, app, tokens["refresh_token"])


# --- row 3: no site resource ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("asks", "scope"), [(USERINFO_RESOURCE, "openid"), (NOTES, "login")], ids=["internal", "asked"]
)
@pytest.mark.parametrize("kind", ["confidential", "public"])
def test_row_3_without_a_site_resource_a_member_is_refused_and_a_weak_owner_steps_up(
    request: pytest.FixtureRequest,
    member: User,
    owner: User,
    kind: str,
    asks: str,
    scope: str,
) -> None:
    """The database holds no such active client (#245), so the generator is asked directly."""
    app = make_app(request, kind)
    arrange(app, State(ALL_APPS, ALL_APPS))  # everything else open
    assert generate(app.fresh(), member, scope, resource_of(asks))
    unlinked = without_a_site(app.row)

    with pytest.raises(RuntimeError):
        generate(unlinked, member, scope, resource_of(asks))
    with pytest.raises(RuntimeError):
        generate(unlinked, owner, scope, resource_of(asks), via_social=True)
    assert not member_level(unlinked, [scope], resource_of(asks))


# --- sites and resources shared ------------------------------------------------------------------


def test_of_two_sites_sharing_the_internal_resource_only_the_one_that_takes_members_opens(
    member_client: Client, request: pytest.FixtureRequest
) -> None:
    shop = make_app(request, "confidential", "Shop")
    back_office = make_app(request, "confidential", "Back office")
    arrange(shop, State())
    use_https(member_client)

    assert member_client.get(request_url(shop, None, "openid")).status_code == 200
    refused = member_client.get(request_url(back_office, None, "openid"))
    assert redirect_error(refused) == "access_denied"


def test_opening_a_shared_resource_to_all_apps_opens_only_the_linked_client(
    member_client: Client, request: pytest.FixtureRequest
) -> None:
    linked = make_app(request, "confidential", "Shop")
    elsewhere = make_app(request, "confidential", "Back office")  # of a site of its own
    shop = Resource.objects.get(url=SHOP)
    set_site_resource(linked.row, shop, actor="test")
    use_https(member_client)
    urls = [request_url(app, SHOP, "read") for app in (linked, elsewhere)]
    for url in urls:
        assert redirect_error(member_client.get(url)) == "access_denied"

    set_resource_member_access(shop, ALL_APPS, actor="test")

    assert member_client.get(urls[0]).status_code == 200
    assert redirect_error(member_client.get(urls[1])) == "access_denied"
    opened = Resource.objects.get(url=SHOP)
    assert not client_accepts_members(without_a_site(elsewhere.row), ["read"], opened)


# --- no resource and the internal resource written out -------------------------------------------


@pytest.mark.parametrize("state", [State(), State(site=CLOSED)], ids=["open", "closed"])
def test_no_resource_and_the_internal_one_end_alike(
    member_client: Client, request: pytest.FixtureRequest, state: State
) -> None:
    """The first sign-in, the code exchange and the refresh."""
    app = make_app(request, "confidential")
    use_https(member_client)
    outcomes = []
    for asks in (None, USERINFO_RESOURCE):
        arrange(app, State())
        url = request_url(app, asks, "openid")
        code = code_for(member_client, url)
        tokens = exchange(member_client, app, code_for(member_client, url))
        arrange(app, state)
        first = member_client.get(url)
        exchanged = exchange_code(member_client, app.row, code, PKCE_VERIFIER, **secret_of(app))
        refreshed = refresh(member_client, app.row, tokens["refresh_token"], **secret_of(app))
        outcomes.append((first.status_code, exchanged.status_code, refreshed.status_code))
    accepted = state == State()
    assert outcomes[0] == outcomes[1] == ((302, 200, 200) if accepted else (302, 400, 400))


# --- the whole way, from a site -------------------------------------------------------------------


def test_a_new_person_from_a_site_signs_up_agrees_consents_and_gets_tokens(
    client: Client,
    fake_providers: FakeProviders,
    request: pytest.FixtureRequest,
    frozen_clock: object,
) -> None:
    """Not signed in: the social button, the new account, the terms, the consent screen."""
    ensure_terms_documents()
    app = make_app(request, "confidential")
    arrange(app, State())
    use_https(client)
    url = request_url(app, None, "openid profile email")

    to_login = client.get(url)
    assert to_login["Location"] == "/login?" + urlencode({"next": url})
    assert 'data-provider="kakao"' in client.get(to_login["Location"]).content.decode()

    signed_up = kakao_login(client, fake_providers, url, kakao_user())
    next_url = terms_redirect(signed_up)
    agreed = agree(client, next_url)
    assert agreed["Location"] == url

    consent = client.get(url)
    assert consent.status_code == 200, consent.headers.get("Location")
    tokens = exchange(client, app, code_for(client, url))
    person = session_user(client)
    assert person is not None
    assert verify_id_token(client, tokens["id_token"], app.row.client_id)["sub"] == person.username
    assert userinfo(client, tokens["access_token"]).json()["acct"] == "member"


@pytest.mark.parametrize(
    ("kind", "state"),
    [
        ("confidential", State(site=CLOSED)),
        ("dcr", State(UNLINKED, ALL_APPS)),
    ],
)
def test_the_owner_from_a_social_login_steps_up_without_going_round(
    logged_in_client: Client,
    owner: User,
    fake_providers: FakeProviders,
    request: pytest.FixtureRequest,
    kind: str,
    state: State,
) -> None:
    app = make_app(request, kind)
    arrange(app, state)
    link_owner_kakao(owner)
    logged_in_client.post("/logout")
    use_https(logged_in_client)
    kakao_login(logged_in_client, fake_providers, "/account", kakao_user(OWNER_KAKAO_ID))
    url = request_url(app, NOTES, "read")

    to_login = logged_in_client.get(url)
    assert to_login["Location"] == "/login?" + urlencode({"next": url})
    page = logged_in_client.get(to_login["Location"])
    assert page.status_code == 200
    assert 'data-slot="step-up"' in page.content.decode()


# --- the login screen ----------------------------------------------------------------------------


def login_screen(client: Client, url: str) -> str:
    return client.get("/login", {"next": url}).content.decode()


def assert_social(client: Client, url: str, *, offered: bool) -> None:
    """The button and the start of a sign-up agree."""
    assert ('data-provider="kakao"' in login_screen(client, url)) is offered
    start = client.get("/login/kakao?" + urlencode({"next": url}))
    assert start.status_code == 302
    assert (urlsplit(start["Location"]).scheme == "https") is offered


@pytest.mark.parametrize("case", CASES, ids=str)
def test_the_login_screen_offers_social_login_where_authorize_accepts(
    client: Client, request: pytest.FixtureRequest, case: Case
) -> None:
    app = make_app(request, case.kind)
    url = request_url(app, case.asks, case.scope)
    arrange(app, case.open)
    assert_social(client, url, offered=True)
    arrange(app, case.shut)
    assert_social(client, url, offered=False)


def test_the_login_screen_ignores_the_scopes_of_an_administrators_client(
    client: Client, request: pytest.FixtureRequest
) -> None:
    app = make_app(request, "confidential")
    arrange(app, State())
    assert_social(client, request_url(app, NOTES, "admin"), offered=True)
    assert_social(client, request_url(app, None, "openid admin"), offered=True)


def test_the_login_screen_reads_a_request_without_resource_and_openid_as_unknown(
    client: Client, request: pytest.FixtureRequest
) -> None:
    app = make_app(request, "confidential")
    arrange(app, State())
    assert_social(client, request_url(app, None, "login"), offered=False)
