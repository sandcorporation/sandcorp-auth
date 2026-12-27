"""The member decision by resource and site resource (#235, spec #233) that logins use (#236,
`tests/test_member_login.py` looks at it through them).

`row_<n>` in a test name is the row of the spec's rule table.
"""

import pytest
from django.contrib.auth.models import User
from django.utils import timezone

from oauth.models import Client as OAuthClient
from oauth.models import Resource, Scope
from services.machine_clients import create_machine_client
from services.members import check_member_grant, client_accepts_members
from services.oidc import USERINFO_RESOURCE
from services.site_resources import takes_site_resource
from services.step_up import member_level
from tests.conftest import (
    closed_confidential_client,
    closed_public_client,
    without_a_site,
)

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def only_the_examples_resources(db: None) -> None:
    """Without the resources the migrations seed: each example names its own, beside the login
    info resource."""
    Resource.objects.exclude(url=USERINFO_RESOURCE).delete()


SHOP = "https://shop.example.com/api"  # the site's resource
NOTES = "https://notes.example.com/api"  # another resource the site asks for
CALLBACK = "https://shop.example.com/callback"
CLOSED, OUR_SITES, ALL_APPS = "closed", "our_sites", "all_apps"
OPEN = [OUR_SITES, ALL_APPS]
ADMIN_MADE = ["confidential", "public"]
SELF_REGISTERED = ["dcr", "cimd"]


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
    name: str = "Shop",
    login_info: bool = False,
) -> OAuthClient:
    if kind == "confidential":
        app = closed_confidential_client(name, [CALLBACK], actor="test").client
    elif kind == "public":
        app = closed_public_client(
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
    if site is None and takes_site_resource(app):
        return without_a_site(app)
    OAuthClient.objects.filter(pk=app.pk).update(site_resource=site)
    return OAuthClient.objects.get(pk=app.pk)


def internal() -> Resource:
    return Resource.objects.get(url=USERINFO_RESOURCE)


# --- the new decision, row by row ---------------------------------------------------------------


@pytest.mark.parametrize("kind", ADMIN_MADE)
@pytest.mark.parametrize("access", OPEN)
def test_row_1_internal_resource_with_an_open_site_resource(kind: str, access: str) -> None:
    app = a_client(kind, site=a_resource(SHOP, access))
    assert client_accepts_members(app, ["openid"], internal())


@pytest.mark.parametrize("kind", ADMIN_MADE)
def test_row_1_a_closed_site_resource_refuses(kind: str) -> None:
    app = a_client(kind, site=a_resource(SHOP, CLOSED))
    assert not client_accepts_members(app, ["openid"], internal())


def test_row_1_the_internal_resource_value_does_not_decide() -> None:
    """A site that takes members and an owner-only one share it: the first opens, not the
    second."""
    shop = a_client("confidential", site=a_resource(SHOP, OUR_SITES))
    owner_only = a_client("confidential")
    assert client_accepts_members(shop, ["openid"], internal())
    assert not client_accepts_members(owner_only, ["openid"], internal())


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
    assert client_accepts_members(app, ["login"], notes) is accepted


def test_row_2_the_site_resource_asked_for_itself() -> None:
    shop = a_resource(SHOP, OUR_SITES)
    app = a_client("confidential", site=shop)
    assert client_accepts_members(app, ["login"], shop)


@pytest.mark.parametrize("kind", ADMIN_MADE)
def test_row_3_no_site_resource_is_closed_whatever_else_is_set(kind: str) -> None:
    app = a_client(kind)
    notes = a_resource(NOTES, ALL_APPS)
    for resource in (notes, internal()):
        assert not client_accepts_members(app, ["read"], resource)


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
    app = a_client(kind)
    notes = a_resource(NOTES, access)
    assert client_accepts_members(app, scopes, notes) is accepted


def test_row_5_a_machine_client_gets_nothing() -> None:
    shop = a_resource(SHOP, ALL_APPS)
    app = a_client("machine")
    assert not client_accepts_members(app, ["read"], shop)


@pytest.mark.parametrize("kind", [*ADMIN_MADE, *SELF_REGISTERED])
def test_row_6_the_owner_with_password_and_totp_is_as_before(kind: str, owner: User) -> None:
    app = a_client(kind)
    notes = a_resource(NOTES, CLOSED)
    check_member_grant(owner, app, ["admin"], notes)  # refuses nothing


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
    assert member_level(app, scopes, notes) is accepted


def test_row_7_without_a_site_resource_the_owner_steps_up() -> None:
    app = a_client("confidential")
    assert not member_level(app, ["login"], a_resource(NOTES, ALL_APPS))


@pytest.mark.parametrize("kind", SELF_REGISTERED)
def test_row_8_a_weak_owner_session_always_steps_up_for_a_self_registered_client(
    kind: str,
) -> None:
    app = a_client(kind)
    assert not member_level(app, ["read"], a_resource(NOTES, ALL_APPS))
