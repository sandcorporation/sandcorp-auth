"""The new member decision by resource and site resource (#235, spec #233), which no login uses
yet, and `manage.py compare_member_rules`, which puts it beside the one they do use.

`row_<n>` in a test name is the row of the spec's rule table.
"""

import io
import re
from itertools import combinations

import pytest
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from audit.models import AuditEvent
from oauth.models import Client as OAuthClient
from oauth.models import Consent, Resource, Scope, SigningKey
from services import member_compare, members, step_up
from services.confidential_clients import create_confidential_client, rotate_client_secret
from services.machine_clients import create_machine_client
from services.members import client_accepts_members_by_resource
from services.oidc import LOGIN_INFO_SCOPES, USERINFO_RESOURCE
from services.public_clients import create_public_client
from services.scope_request import ScopeRequestRefused, check_scope_request
from services.step_up import member_level_by_resource
from tests.conftest import (
    FakeProviders,
    exchange_code,
    obtain_authorization_code,
    refresh,
    use_https,
)
from tests.test_member_access import authorize_url, generate
from tests.test_members import redirect_error
from tests.test_oidc import unverified
from tests.test_owner_social import OWNER_KAKAO_ID, link_owner_kakao
from tests.test_social_login import kakao_login, kakao_user

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def only_the_examples_resources(db: None) -> None:
    """Without the resources the migrations seed (they are closed, so every client that allows
    members differs at them): each example names its own, beside the login info resource."""
    Resource.objects.exclude(url=USERINFO_RESOURCE).delete()


SHOP = "https://shop.example.com/api"  # the site's resource
NOTES = "https://notes.example.com/api"  # another resource the site asks for
CALLBACK = "https://shop.example.com/callback"
CLOSED, OUR_SITES, ALL_APPS = "closed", "our_sites", "all_apps"
OPEN = [OUR_SITES, ALL_APPS]
ADMIN_MADE = ["confidential", "public"]
SELF_REGISTERED = ["dcr", "cimd"]
NO_RESOURCE = "(리소스 없음)"
OWNER, SOCIAL, MEMBER = "대표", "대표(소셜 세션)", "일반 사용자"


def a_resource(url: str, access: str, opened: tuple[str, ...] = ("read",)) -> Resource:
    """`read` (and any of `opened`) open to members, `login` and `admin` not marked."""
    resource = Resource.objects.create(name=url, url=url, member_access=access)
    for name in {"read", "login", "admin", *opened}:
        Scope.objects.create(
            resource=resource, name=name, description=name, members_allowed=name in opened
        )
    return resource


def a_client(
    kind: str,
    *,
    site: Resource | None = None,
    allows_members: bool = False,
    name: str = "Shop",
    login_info: bool = False,
) -> OAuthClient:
    if kind == "confidential":
        app = create_confidential_client(name, [CALLBACK], actor="test").client
    elif kind == "public":
        app = create_public_client(
            name, ["http://127.0.0.1:5123/callback"], login_info=login_info, actor="test"
        )
    elif kind == "machine":
        app = create_machine_client(name, SHOP, ["read"], actor="test").client
    else:
        number = OAuthClient.objects.count()
        app = OAuthClient.objects.create(
            client_id=f"https://app{number}.example.com/{kind}.json",
            name=name,
            redirect_uris=[CALLBACK],
            registered_via=kind,
            created_at=timezone.now(),
        )
    OAuthClient.objects.filter(pk=app.pk).update(site_resource=site, allows_members=allows_members)
    return OAuthClient.objects.get(pk=app.pk)


def internal() -> Resource:
    return Resource.objects.get(url=USERINFO_RESOURCE)


# --- the new decision, row by row ---------------------------------------------------------------


@pytest.mark.parametrize("kind", ADMIN_MADE)
@pytest.mark.parametrize("access", OPEN)
def test_row_1_internal_resource_with_an_open_site_resource(kind: str, access: str) -> None:
    app = a_client(kind, site=a_resource(SHOP, access))
    assert client_accepts_members_by_resource(app, ["openid"], internal())


@pytest.mark.parametrize("kind", ADMIN_MADE)
def test_row_1_a_closed_site_resource_refuses(kind: str) -> None:
    app = a_client(kind, site=a_resource(SHOP, CLOSED), allows_members=True)
    assert not client_accepts_members_by_resource(app, ["openid"], internal())


def test_row_1_the_internal_resource_value_does_not_decide() -> None:
    """A site that takes members and an owner-only one share it: the first opens, not the
    second."""
    shop = a_client("confidential", site=a_resource(SHOP, OUR_SITES))
    owner_only = a_client("confidential")
    assert client_accepts_members_by_resource(shop, ["openid"], internal())
    assert not client_accepts_members_by_resource(owner_only, ["openid"], internal())


@pytest.mark.parametrize("kind", ADMIN_MADE)
@pytest.mark.parametrize(
    ("site_access", "asked_access", "accepted"),
    [
        (OUR_SITES, OUR_SITES, True),
        (ALL_APPS, ALL_APPS, True),
        (OUR_SITES, CLOSED, False),
        (CLOSED, OUR_SITES, False),
        (CLOSED, CLOSED, False),
    ],
)
def test_row_2_both_the_site_resource_and_the_asked_one_must_open(
    kind: str, site_access: str, asked_access: str, accepted: bool
) -> None:
    app = a_client(kind, site=a_resource(SHOP, site_access))
    notes = a_resource(NOTES, asked_access)
    assert client_accepts_members_by_resource(app, ["login"], notes) is accepted


def test_row_2_the_site_resource_asked_for_itself() -> None:
    shop = a_resource(SHOP, OUR_SITES)
    app = a_client("confidential", site=shop)
    assert client_accepts_members_by_resource(app, ["login"], shop)


@pytest.mark.parametrize("kind", ADMIN_MADE)
def test_row_3_no_site_resource_is_closed_whatever_else_is_set(kind: str) -> None:
    app = a_client(kind, allows_members=True)
    notes = a_resource(NOTES, ALL_APPS)
    for resource in (notes, internal()):
        assert not client_accepts_members_by_resource(app, ["read"], resource)


@pytest.mark.parametrize("kind", SELF_REGISTERED)
@pytest.mark.parametrize(
    ("access", "scopes", "accepted"),
    [
        (ALL_APPS, ["read"], True),
        (OUR_SITES, ["read"], False),
        (CLOSED, ["read"], False),
        (ALL_APPS, ["login"], False),
        (ALL_APPS, ["read", "admin"], False),
        (ALL_APPS, [], False),
    ],
)
def test_row_4_a_self_registered_client(
    kind: str, access: str, scopes: list[str], accepted: bool
) -> None:
    app = a_client(kind, allows_members=True)  # the old mark does not decide
    notes = a_resource(NOTES, access)
    assert client_accepts_members_by_resource(app, scopes, notes) is accepted


def test_row_5_a_machine_client_gets_nothing() -> None:
    shop = a_resource(SHOP, ALL_APPS)
    app = a_client("machine", allows_members=True)
    assert not client_accepts_members_by_resource(app, ["read"], shop)


@pytest.mark.parametrize("kind", [*ADMIN_MADE, *SELF_REGISTERED])
def test_row_6_the_owner_with_password_and_totp_is_as_before(kind: str) -> None:
    app = a_client(kind)
    notes = a_resource(NOTES, CLOSED)
    assert member_compare.outcomes(app, ["admin"], notes, "owner") == ("받음", "받음")


@pytest.mark.parametrize("kind", ADMIN_MADE)
@pytest.mark.parametrize(
    ("site_access", "asked_access", "scopes", "accepted"),
    [
        (OUR_SITES, OUR_SITES, ["read", "login"], True),
        (OUR_SITES, OUR_SITES, ["admin"], False),  # not a member scope
        (OUR_SITES, CLOSED, ["login"], False),
        (CLOSED, OUR_SITES, ["login"], False),
    ],
)
def test_row_7_a_weak_owner_session_gets_what_a_member_could(
    kind: str, site_access: str, asked_access: str, scopes: list[str], accepted: bool
) -> None:
    app = a_client(kind, site=a_resource(SHOP, site_access))
    notes = a_resource(NOTES, asked_access)
    assert member_level_by_resource(app, scopes, notes) is accepted


def test_row_7_without_a_site_resource_the_owner_steps_up() -> None:
    app = a_client("confidential", allows_members=True)
    assert not member_level_by_resource(app, ["login"], a_resource(NOTES, ALL_APPS))


@pytest.mark.parametrize("kind", SELF_REGISTERED)
def test_row_8_a_weak_owner_session_always_steps_up_for_a_self_registered_client(
    kind: str,
) -> None:
    app = a_client(kind, allows_members=True)
    assert not member_level_by_resource(app, ["read"], a_resource(NOTES, ALL_APPS))


# --- every login still uses the old decision ----------------------------------------------------


def test_logins_still_follow_allows_members(
    member_client: Client, member: User, signing_key: SigningKey
) -> None:
    """Old: yes (the mark). New: no (no site resource, a closed resource)."""
    notes = a_resource(NOTES, CLOSED)
    app = a_client("confidential", allows_members=True)
    secret = rotate_client_secret(app, actor="test")
    assert not client_accepts_members_by_resource(app, ["login"], notes)

    code, verifier = obtain_authorization_code(member_client, app, resource=NOTES, scope="login")
    exchanged = exchange_code(member_client, app, code, verifier, client_secret=secret)
    assert exchanged.status_code == 200, exchanged.content
    refreshed = refresh(member_client, app, exchanged.json()["refresh_token"], client_secret=secret)
    assert refreshed.status_code == 200, refreshed.content
    assert unverified(generate(app, member, "login", notes))["acct"] == "member"


def test_logins_still_ignore_the_site_resource(
    client: Client, member: User, signing_key: SigningKey
) -> None:
    """Old: no (the mark is off). New: yes. Neither /authorize, the generator nor the login
    screen listens to the new one."""
    shop = a_resource(SHOP, ALL_APPS)
    app = a_client("confidential", site=shop)
    assert client_accepts_members_by_resource(app, ["read"], shop)
    url = authorize_url(app, scope="read", resource=SHOP)
    use_https(client)
    assert "data-provider" not in client.get("/login", {"next": url}).content.decode()
    client.force_login(member)
    assert redirect_error(client.get(url)) == "access_denied"
    with pytest.raises(RuntimeError):
        generate(app, member, "read", shop)


def test_owner_social_login_still_follows_allows_members(
    logged_in_client: Client,
    owner: User,
    signing_key: SigningKey,
    fake_providers: FakeProviders,
) -> None:
    a_resource(NOTES, CLOSED)
    app = a_client("confidential", allows_members=True)
    link_owner_kakao(owner)
    logged_in_client.post("/logout")
    use_https(logged_in_client)
    url = authorize_url(app, scope="login", resource=NOTES)
    kakao_login(logged_in_client, fake_providers, url, kakao_user(OWNER_KAKAO_ID))
    assert logged_in_client.get(url).status_code == 200  # the consent screen, not step-up


# --- the comparison -----------------------------------------------------------------------------


def run_compare() -> str:
    out = io.StringIO()
    call_command("compare_member_rules", stdout=out)
    return out.getvalue()


def lines(output: str) -> list[list[str]]:
    """The differing lines, as their tab-separated columns."""
    return [line.split("\t") for line in output.splitlines() if "\t" in line]


def totals(output: str) -> tuple[int, int, int]:
    found = re.search(r"견준 수: (\d+), 다른 수: (\d+)\(살아 있는 동의가 있는 것 (\d+)\)", output)
    assert found, output
    return int(found[1]), int(found[2]), int(found[3])


def unlinked_count(output: str) -> int:
    found = re.search(
        r"사이트 리소스가 비어 있고 「일반 사용자 허용」이 켜진 클라이언트: (\d+)", output
    )
    assert found, output
    return int(found[1])


def rightly_linked() -> tuple[OAuthClient, OAuthClient]:
    """A site that takes members, linked to its open resource, and an owner-only one."""
    shop = a_resource(SHOP, OUR_SITES)
    return (
        a_client("confidential", site=shop, allows_members=True, name="Shop"),
        a_client("confidential", name="Back office"),
    )


def test_compare_finds_nothing_when_linked_as_before() -> None:
    rightly_linked()
    output = run_compare()
    compared, differing, consented = totals(output)
    assert compared > 0 and (differing, consented) == (0, 0)
    assert lines(output) == []
    assert unlinked_count(output) == 0


def test_compare_shows_a_line_for_each_difference() -> None:
    a_resource(SHOP, OUR_SITES)
    app = a_client("confidential", allows_members=True, name="Shop")  # not linked
    output = run_compare()
    found = lines(output)
    assert [app.client_id, "Shop", SHOP, "read", MEMBER, "받음 → 거절", "동의 없음"] in found
    assert [app.client_id, "Shop", SHOP, "login", SOCIAL, "받음 → step-up", "동의 없음"] in found
    # no resource, and the internal resource written out: the same outcome
    for resource in (NO_RESOURCE, USERINFO_RESOURCE):
        assert [
            app.client_id,
            "Shop",
            resource,
            "openid",
            MEMBER,
            "받음 → 거절",
            "동의 없음",
        ] in found
    assert not [line for line in found if line[4] == OWNER]
    compared, differing, consented = totals(output)
    assert compared > differing == len(found) and consented == 0
    assert unlinked_count(output) == 1


def test_compare_leaves_out_a_bundle_that_a_smaller_one_already_shows() -> None:
    """One line per scope that changes the outcome, not one per combination with it."""
    a_resource(SHOP, CLOSED)
    a_client("confidential", site=a_resource(NOTES, OUR_SITES), allows_members=True)
    output = run_compare()
    shown = {line[3] for line in lines(output) if line[2] == SHOP and line[4] == MEMBER}
    assert shown == {"login", "read"}
    assert totals(output)[0] > totals(output)[1] == len(lines(output))


def test_compare_shows_a_wrong_link() -> None:
    """Linked to a resource that is not open yet: what the mark gave is lost."""
    a_resource(SHOP, OUR_SITES)
    app = a_client("confidential", site=a_resource(NOTES, CLOSED), allows_members=True)
    found = lines(run_compare())
    assert [app.client_id, "Shop", SHOP, "read", MEMBER, "받음 → 거절", "동의 없음"] in found


def test_compare_shows_what_opens() -> None:
    """A link without the mark: the new rule gives what the old one did not."""
    app = a_client("confidential", site=a_resource(SHOP, OUR_SITES))
    found = lines(run_compare())
    assert [app.client_id, "Shop", SHOP, "read", MEMBER, "거절 → 받음", "동의 없음"] in found
    assert [app.client_id, "Shop", SHOP, "read", SOCIAL, "step-up → 받음", "동의 없음"] in found


def consent_for(user: User, app: OAuthClient, resource: Resource, *, revoked: bool = False) -> None:
    now = timezone.now()
    Consent.objects.create(
        user=user,
        client=app,
        resource=resource,
        scopes=["read"],
        granted_at=now,
        revoked_at=now if revoked else None,
    )


def test_compare_marks_the_lines_with_a_live_consent(member: User, owner: User) -> None:
    shop = a_resource(SHOP, OUR_SITES)
    notes = a_resource(NOTES, OUR_SITES)
    app = a_client("confidential", allows_members=True)
    consent_for(member, app, shop)
    consent_for(owner, app, shop)
    consent_for(member, app, notes, revoked=True)
    consent_for(member, app, internal())

    output = run_compare()
    marks = {(line[2], line[4], line[6]) for line in lines(output)}
    assert (SHOP, MEMBER, "일반 사용자의 동의 있음") in marks
    assert (SHOP, SOCIAL, "대표의 동의 있음") in marks
    assert (NOTES, MEMBER, "동의 없음") in marks
    assert (NOTES, SOCIAL, "동의 없음") in marks
    # one consent for both ways of asking for the internal resource
    for resource in (NO_RESOURCE, USERINFO_RESOURCE):
        assert (resource, MEMBER, "일반 사용자의 동의 있음") in marks
        assert (resource, SOCIAL, "동의 없음") in marks
    consented = [line for line in lines(output) if line[6] != "동의 없음"]
    assert totals(output)[2] == len(consented) > 0


@pytest.mark.parametrize("with_machine", [False, True])
def test_compare_with_nothing_to_compare_fails(with_machine: bool) -> None:
    if with_machine:
        a_resource(SHOP, OUR_SITES)
        a_client("machine")
    out = io.StringIO()
    with pytest.raises(CommandError, match="견준 것이 없습니다"):
        call_command("compare_member_rules", stdout=out)
    assert "차이 없음" not in out.getvalue()


def test_compare_leaves_inactive_clients_out() -> None:
    a_resource(SHOP, OUR_SITES)
    app = a_client("confidential", allows_members=True)
    a_client("confidential", name="Back office")
    OAuthClient.objects.filter(pk=app.pk).update(active=False)
    output = run_compare()
    assert app.client_id not in output
    assert unlinked_count(output) == 0


def test_compare_only_reads_and_prints_no_account(member: User, owner: User) -> None:
    shop = a_resource(SHOP, OUR_SITES)
    app = a_client("confidential", allows_members=True, name="Shop\nforged\tline")
    consent_for(member, app, shop)
    events = AuditEvent.objects.count()
    with CaptureQueriesContext(connection) as queries:
        output = run_compare()
    assert [q["sql"] for q in queries if not q["sql"].startswith("SELECT")] == []
    assert AuditEvent.objects.count() == events
    assert {line[1] for line in lines(output)} == {"Shop forged line"}
    secret_hash = OAuthClient.objects.get(pk=app.pk).secret_hash
    for hidden in (member.username, member.email, member.first_name, owner.username, secret_hash):
        assert hidden not in output


def test_compare_query_count_does_not_grow_with_rows(member: User) -> None:
    def count() -> int:
        with CaptureQueriesContext(connection) as queries:
            run_compare()
        return len(queries)

    shop = a_resource(SHOP, OUR_SITES)
    consent_for(member, a_client("confidential", site=shop, allows_members=True), shop)
    before = count()
    for number in range(3):
        resource = a_resource(f"https://r{number}.example.com/api", ALL_APPS, ("read", "write"))
        for kind in ("confidential", "public", "dcr"):
            app = a_client(kind, site=resource if kind != "dcr" else None, allows_members=True)
            consent_for(member, app, resource)
    assert count() == before


@pytest.mark.parametrize(
    ("module", "name"),
    [
        (members, "client_accepts_members"),
        (members, "client_accepts_members_by_resource"),
        (step_up, "member_level"),
        (step_up, "member_level_by_resource"),
    ],
)
def test_a_broken_rule_shows_in_the_comparison(
    monkeypatch: pytest.MonkeyPatch, module: object, name: str
) -> None:
    rightly_linked()  # no difference as it is; "Back office" must get nothing
    monkeypatch.setattr(module, name, lambda *_: True)
    assert totals(run_compare())[1] > 0


def every_subset_bundles(app: OAuthClient, resource: Resource) -> list[list[str]]:
    """Every scope bundle `app` may send for `resource`, by brute force."""
    own = {scope.name for scope in resource.scopes.all()}
    names = sorted(own | LOGIN_INFO_SCOPES)
    found = []
    for size in range(1, len(names) + 1):
        for bundle in combinations(names, size):
            try:
                check_scope_request(list(bundle), app, resource.url, own)
            except ScopeRequestRefused:
                continue
            found.append(list(bundle))
    return found


type Seen = set[tuple[str, str | None, str, str, str]]


def test_reduced_bundles_show_what_every_subset_shows() -> None:
    """A small example with every kind of scope (opened, `login`, never a member's, login info)
    and every kind of client."""
    shop = a_resource(SHOP, OUR_SITES, ("read", "write"))
    notes = a_resource(NOTES, CLOSED, ("read", "login"))
    # "edit" sorts before "login": an opened scope must not stand for one that is not.
    mcp = a_resource("https://mcp.example.com/mcp", ALL_APPS, ("edit", "write"))
    Scope.objects.filter(resource=internal(), name="profile").update(members_allowed=True)
    # Only `login` for members: a login info name must not stand for it.
    a_resource("https://old.example.com/api", CLOSED, ())
    a_client("confidential", site=shop, allows_members=True)
    a_client("confidential", allows_members=True)
    a_client("confidential", site=notes)
    a_client("confidential", site=mcp)
    a_client("public", site=shop, login_info=True)
    a_client("public", allows_members=True)
    a_client("dcr", allows_members=True)
    a_client("cimd")

    resources = list(Resource.objects.prefetch_related("scopes"))
    everything: Seen = set()
    for app in OAuthClient.objects.select_related("site_resource"):
        for resource in resources:
            forms: list[str | None] = [resource.url]
            if resource.url == USERINFO_RESOURCE:
                forms.append(None)
            for bundle in every_subset_bundles(app, resource):
                for account in member_compare.ACCOUNTS:
                    old, new = member_compare.outcomes(app, bundle, resource, account)
                    if old != new:
                        for form in forms:
                            if form is None and "openid" not in bundle:
                                continue
                            everything.add((app.client_id, form, account, old, new))

    reduced: Seen = {
        (d.client.client_id, d.resource_url, d.account, d.old, d.new)
        for d in member_compare.compare().differences
    }
    assert everything and reduced == everything
