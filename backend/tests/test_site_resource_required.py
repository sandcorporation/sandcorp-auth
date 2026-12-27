"""A client the administrator makes for people needs a site resource (#244, spec #233
「반드시 잇기」, deploy C): the create commands and the admin add form, the change command and
form, and `resources create`. No database constraint yet (deploy D, #245); the last tests put
the one of the spec in by hand to see that this release works under it.
"""

import io
import json
from collections.abc import Iterator

import pytest
from django.conf import settings
from django.core.management import CommandError, call_command
from django.db import IntegrityError, connection, transaction
from django.db.models import CheckConstraint, Q
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from audit.models import AuditEvent
from oauth.models import Client as OAuthClient
from oauth.models import Resource, Scope
from services.clients import find_client
from services.machine_clients import create_machine_client
from services.oidc import USERINFO_RESOURCE
from tests.conftest import (
    CIMD_URL,
    FakeHttp,
    cimd_document,
    register,
    unlinked_confidential_client,
)

pytestmark = pytest.mark.django_db

SHOP = "https://shop.example.com/api"
BLOG = "https://blog.example.com/api"
CALLBACK = "https://shop.example.com/callback"
LOOPBACK = "http://127.0.0.1:5123/callback"
ADD_URL = f"/{settings.ADMIN_PATH}oauth/client/add/"
CONFIDENTIAL = ["create-confidential", "--name=Shop admin", f"--redirect-uri={CALLBACK}"]
PUBLIC = ["create-public", "--name=Shop desktop", f"--redirect-uri={LOOPBACK}"]
CREATE = [CONFIDENTIAL, PUBLIC]


@pytest.fixture
def shop(db: None) -> Resource:
    resource = Resource.objects.create(name="Shop", url=SHOP)
    Scope.objects.create(resource=resource, name="login", description="login")
    return resource


@pytest.fixture
def blog(db: None) -> Resource:
    return Resource.objects.create(name="Blog", url=BLOG)


def run(*args: str) -> str:
    out = io.StringIO()
    call_command(*args, stdout=out)
    return out.getvalue()


def nothing_was_left(events_before: int) -> None:
    assert not OAuthClient.objects.exists()
    assert AuditEvent.objects.count() == events_before


def site_of(app: OAuthClient) -> str | None:
    found = OAuthClient.objects.select_related("site_resource").get(pk=app.pk)
    return None if found.site_resource is None else found.site_resource.url


# --- creating ---------------------------------------------------------------------------------


@pytest.mark.parametrize("create", CREATE)
def test_a_create_command_without_a_site_resource_makes_nothing(create: list[str]) -> None:
    before = AuditEvent.objects.count()
    out = io.StringIO()
    with pytest.raises(CommandError, match="--site-resource"):
        call_command("clients", *create, stdout=out)
    assert out.getvalue() == ""  # no secret
    nothing_was_left(before)


@pytest.mark.parametrize(
    ("url", "why"),
    [
        (USERINFO_RESOURCE, "로그인 정보용 내부 리소스"),
        ("https://unknown.example.com/api", "리소스가 없습니다"),
        ("", "리소스가 없습니다"),
    ],
)
@pytest.mark.parametrize("create", CREATE)
def test_a_create_command_with_a_refused_site_resource_makes_nothing(
    create: list[str], url: str, why: str
) -> None:
    before = AuditEvent.objects.count()
    out = io.StringIO()
    with pytest.raises(CommandError, match=why):
        call_command("clients", *create, f"--site-resource={url}", stdout=out)
    assert out.getvalue() == ""
    nothing_was_left(before)


def client_writes(queries: CaptureQueriesContext) -> list[str]:
    return [
        query["sql"].split()[0]
        for query in queries
        if query["sql"].startswith(("INSERT INTO `oauth_client`", "UPDATE `oauth_client`"))
    ]


@pytest.mark.parametrize("create", CREATE)
def test_a_create_command_writes_the_client_and_its_link_once(
    shop: Resource, create: list[str]
) -> None:
    with CaptureQueriesContext(connection) as queries:
        run("clients", *create, f"--site-resource={SHOP}")
    assert client_writes(queries) == ["INSERT"]
    app = OAuthClient.objects.get()
    assert site_of(app) == SHOP
    created = AuditEvent.objects.get(kind="client.created", client_id=app.client_id)
    assert created.detail["site_resource"] == SHOP
    assert not AuditEvent.objects.filter(kind="client.site_resource_changed").exists()


def add_form(site: str, **fields: str) -> dict[str, str]:
    return {"name": "Shop admin", "redirect_uris_text": CALLBACK, "site_resource": site} | fields


def field_errors(response: object) -> dict[str, list[str]]:
    errors: dict[str, list[str]] = response.context["adminform"].form.errors  # type: ignore[attr-defined]
    return errors


def test_the_admin_add_form_marks_the_site_resource_required(
    logged_in_client: Client, shop: Resource
) -> None:
    page = logged_in_client.get(ADD_URL).content.decode()
    assert '<label class="required" for="id_site_resource">사이트 리소스:</label>' in page
    select = page.split('name="site_resource"')[1].split("</select>")[0]
    assert SHOP in select
    assert USERINFO_RESOURCE not in select


@pytest.mark.parametrize("site", ["", "internal"])
def test_the_admin_add_form_makes_nothing_without_a_site_resource(
    logged_in_client: Client, site: str
) -> None:
    if site == "internal":
        site = str(Resource.objects.get(url=USERINFO_RESOURCE).pk)
    before = AuditEvent.objects.count()

    response = logged_in_client.post(ADD_URL, add_form(site))

    assert response.status_code == 200  # the form again
    assert list(field_errors(response)) == ["site_resource"]
    assert "client_secret" not in response.content.decode()
    nothing_was_left(before)


def test_the_admin_add_form_writes_the_client_and_its_link_once(
    logged_in_client: Client, shop: Resource
) -> None:
    with CaptureQueriesContext(connection) as queries:
        response = logged_in_client.post(ADD_URL, add_form(str(shop.pk)))
    assert response.status_code == 302, response.content
    assert client_writes(queries) == ["INSERT"]
    app = OAuthClient.objects.get()
    assert site_of(app) == SHOP
    created = AuditEvent.objects.get(kind="client.created", client_id=app.client_id)
    assert (created.actor, created.detail["site_resource"]) == ("farrar142", SHOP)


# --- changing ---------------------------------------------------------------------------------


def linked(shop: Resource, create: list[str] = CONFIDENTIAL, *, active: bool = True) -> OAuthClient:
    run("clients", *create, f"--site-resource={shop.url}")
    app = OAuthClient.objects.get()
    OAuthClient.objects.filter(pk=app.pk).update(active=active)
    app.active = active
    return app


@pytest.mark.parametrize("args", [["--clear"], [f"--resource={BLOG}", "--clear"], []])
def test_the_site_resource_command_cannot_clear(
    shop: Resource, blog: Resource, args: list[str]
) -> None:
    app = linked(shop)
    with pytest.raises(CommandError, match="--clear|--resource"):
        run("clients", "site-resource", f"--client-id={app.client_id}", *args)
    assert site_of(app) == SHOP


def test_the_site_resource_command_help_has_no_clear(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        call_command("clients", "site-resource", "--help")
    assert "--clear" not in capsys.readouterr().out


def test_the_site_resource_command_changes_the_link(shop: Resource, blog: Resource) -> None:
    app = linked(shop)
    run("clients", "site-resource", f"--client-id={app.client_id}", f"--resource={BLOG}")
    assert site_of(app) == BLOG


def change_url(app: OAuthClient) -> str:
    return reverse("admin:oauth_client_change", args=[app.pk])


def change_form(
    app: OAuthClient, site: str, *, active: bool, name: str = "renamed"
) -> dict[str, str]:
    form = {
        "name": name,
        "redirect_uris": json.dumps(app.redirect_uris),
        "post_logout_redirect_uris": "[]",
        "passkey_step_up": "on",
        "webhook_url": "",
        "site_resource": site,
    }
    return form | ({"active": "on"} if active else {})


def saved(app: OAuthClient) -> tuple[str, bool, str | None]:
    found = OAuthClient.objects.get(pk=app.pk)
    return found.name, found.active, site_of(app)


@pytest.mark.parametrize("active", [True, False])
def test_the_admin_cannot_clear_a_link(
    logged_in_client: Client, shop: Resource, active: bool
) -> None:
    app = linked(shop, active=active)
    events = AuditEvent.objects.count()

    response = logged_in_client.post(change_url(app), change_form(app, "", active=active))

    assert response.status_code == 200
    assert list(field_errors(response)) == ["site_resource"]
    assert "비울 수 없습니다" in field_errors(response)["site_resource"][0]
    assert saved(app) == ("Shop admin", active, SHOP)
    assert AuditEvent.objects.count() == events


def test_the_admin_changes_the_link(
    logged_in_client: Client, shop: Resource, blog: Resource
) -> None:
    app = linked(shop)
    response = logged_in_client.post(change_url(app), change_form(app, str(blog.pk), active=True))
    assert response.status_code == 302, response.content
    assert saved(app) == ("renamed", True, BLOG)


def unlinked(*, active: bool) -> OAuthClient:
    """A client from before this release: made without a site resource, never linked."""
    app = unlinked_confidential_client("Old admin", [CALLBACK]).client
    OAuthClient.objects.filter(pk=app.pk).update(active=active)
    app.active = active
    return app


def test_the_admin_edits_an_unlinked_inactive_client(logged_in_client: Client) -> None:
    app = unlinked(active=False)
    response = logged_in_client.post(change_url(app), change_form(app, "", active=False))
    assert response.status_code == 302, response.content
    assert saved(app) == ("renamed", False, None)


@pytest.mark.parametrize("was_active", [False, True])
def test_the_admin_refuses_an_active_client_without_a_link(
    logged_in_client: Client, was_active: bool
) -> None:
    """Turning it on; and keeping on one the previous release made during the deploy."""
    app = unlinked(active=was_active)

    response = logged_in_client.post(change_url(app), change_form(app, "", active=True))

    assert response.status_code == 200
    assert list(field_errors(response)) == ["site_resource"]
    assert saved(app) == ("Old admin", was_active, None)


def test_the_admin_turns_an_unlinked_client_off(logged_in_client: Client) -> None:
    app = unlinked(active=True)
    response = logged_in_client.post(change_url(app), change_form(app, "", active=False))
    assert response.status_code == 302, response.content
    assert saved(app) == ("renamed", False, None)


def test_the_admin_links_and_turns_on_in_one_save(logged_in_client: Client, shop: Resource) -> None:
    app = unlinked(active=False)
    response = logged_in_client.post(change_url(app), change_form(app, str(shop.pk), active=True))
    assert response.status_code == 302, response.content
    assert saved(app) == ("renamed", True, SHOP)


def make_other_client(kind: str, fake_http: FakeHttp, client: Client) -> OAuthClient:
    if kind == "machine":
        return create_machine_client("Shop batch", SHOP, ["login"], actor="test").client
    if kind == "dcr":
        status, body = register(client)
        assert status == 201, body
        return OAuthClient.objects.get(client_id=body["client_id"])
    fake_http.put_json(CIMD_URL, cimd_document(CIMD_URL))
    found = find_client(CIMD_URL)
    assert found is not None
    return found


@pytest.mark.parametrize("kind", ["machine", "dcr", "cimd"])
def test_other_clients_are_made_and_edited_without_a_site_resource(
    logged_in_client: Client, shop: Resource, fake_http: FakeHttp, kind: str
) -> None:
    app = make_other_client(kind, fake_http, Client())
    assert site_of(app) is None
    form: dict[str, str] = {
        "name": "renamed",
        "redirect_uris": json.dumps(app.redirect_uris),
        "post_logout_redirect_uris": "[]",
        "passkey_step_up": "on",
        "webhook_url": "",
        "active": "on",
    }
    response = logged_in_client.post(change_url(app), form)
    assert response.status_code == 302, response.content
    assert saved(app) == ("renamed", True, None)


# --- resources create -------------------------------------------------------------------------


def create_resource(name: str = "Shop", url: str = SHOP) -> str:
    return run("resources", "create", f"--name={name}", f"--url={url}")


def all_resources() -> list[tuple[str, str, str]]:
    return list(Resource.objects.order_by("url").values_list("name", "url", "member_access"))


def test_resources_create_makes_a_closed_resource_with_an_audit_record() -> None:
    assert SHOP in create_resource(" Shop ", f" {SHOP} ")  # stripped, as the admin form does
    found = Resource.objects.get(url=SHOP)
    assert (found.name, found.member_access, found.machine_token_alg) == ("Shop", "closed", "EdDSA")
    event = AuditEvent.objects.get(kind="resource.created")
    assert event.actor == "manage.py resources"
    assert event.detail == {"resource": SHOP, "name": "Shop", "member_access": "closed"}
    assert f"{SHOP}\tEdDSA\tclosed" in run("resources", "list").splitlines()


def test_resources_create_leaves_an_existing_url_alone(shop: Resource) -> None:
    Resource.objects.filter(pk=shop.pk).update(member_access="our_sites")
    before, events = all_resources(), AuditEvent.objects.count()
    with pytest.raises(CommandError) as refused:
        create_resource("Another")
    assert refused.value.returncode == 1
    assert "이미" in str(refused.value)
    assert all_resources() == before
    assert AuditEvent.objects.count() == events


@pytest.mark.parametrize(
    ("name", "url"),
    [
        ("", SHOP),
        ("x" * 101, SHOP),
        ("Shop", ""),
        ("Shop", "shop.example.com/api"),
        ("Shop", "not a url"),
        ("Shop", "https://shop.example.com/" + "a" * 200),
    ],
)
def test_resources_create_checks_what_the_admin_form_checks(name: str, url: str) -> None:
    before, events = all_resources(), AuditEvent.objects.count()
    with pytest.raises(CommandError) as refused:
        create_resource(name, url)
    assert refused.value.returncode == 1
    assert all_resources() == before
    assert AuditEvent.objects.count() == events


# --- under the database constraint of deploy D (#245) -----------------------------------------

# Spec #233: an active confidential or public client the administrator registered has a link.
D_CONSTRAINT = CheckConstraint(
    condition=Q(active=False)
    | ~Q(registered_via="admin")
    | ~Q(kind__in=["confidential", "public"])
    | Q(site_resource__isnull=False),
    name="preview_oauth_client_active_admin_has_site",
)


@pytest.fixture
def under_the_d_constraint(transactional_db: None) -> Iterator[None]:
    """The constraint of #245 in the test database, taken out again however the test ends."""
    with connection.schema_editor() as editor:
        editor.add_constraint(OAuthClient, D_CONSTRAINT)
    try:
        yield
    finally:
        with connection.schema_editor() as editor:
            editor.remove_constraint(OAuthClient, D_CONSTRAINT)


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
def test_this_release_creates_changes_and_turns_off_under_the_d_constraint(
    under_the_d_constraint: None, logged_in_client: Client, fake_http: FakeHttp
) -> None:
    browser = logged_in_client
    shop = Resource.objects.create(name="Shop", url=SHOP)
    Scope.objects.create(resource=shop, name="login", description="login")
    blog = Resource.objects.create(name="Blog", url=BLOG)

    # the three ways to make one
    run("clients", *CONFIDENTIAL, f"--site-resource={SHOP}")
    run("clients", *PUBLIC, f"--site-resource={SHOP}")
    added = browser.post(ADD_URL, add_form(str(shop.pk), name="from the admin"))
    assert added.status_code == 302, added.content
    first, second, third = OAuthClient.objects.order_by("created_at", "pk")

    # change the link, by command and by the admin
    run("clients", "site-resource", f"--client-id={first.client_id}", f"--resource={BLOG}")
    changed = browser.post(change_url(third), change_form(third, str(blog.pk), active=True))
    assert changed.status_code == 302, changed.content

    # turn off, by the list action and by the change form
    action = {"action": "deactivate", "_selected_action": [str(first.pk)]}
    assert browser.post(reverse("admin:oauth_client_changelist"), action).status_code == 302
    off = browser.post(change_url(second), change_form(second, str(shop.pk), active=False))
    assert off.status_code == 302, off.content

    # link and turn on in one save; an unlinked inactive one can be there
    OAuthClient.objects.filter(pk=second.pk).update(site_resource=None)
    edited = browser.post(change_url(second), change_form(second, "", active=False))
    assert edited.status_code == 302, edited.content
    on = browser.post(change_url(second), change_form(second, str(blog.pk), active=True))
    assert on.status_code == 302, on.content

    # the others stay without one
    create_machine_client("Shop batch", SHOP, ["login"], actor="test")
    make_other_client("dcr", fake_http, Client())
    make_other_client("cimd", fake_http, Client())

    active = OAuthClient.objects.filter(active=True, registered_via="admin")
    assert {(app.pk, site_of(app)) for app in active.exclude(kind="machine")} == {
        (second.pk, BLOG),
        (third.pk, BLOG),
    }
    with pytest.raises(IntegrityError), transaction.atomic():  # the constraint is there
        OAuthClient.objects.filter(pk=second.pk).update(site_resource=None)
