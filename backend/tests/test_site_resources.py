"""A client's 「사이트 리소스」 (`Client.site_resource`, #235, spec #233): the resource of the site
a client made by the administrator logs people into. Linked, unlinked and seen with
`manage.py clients` and in the admin. Nothing about a login reads it yet.

The last tests stand for the previous release's containers, which run beside this one during a
deploy and know nothing about the new column.
"""

import io
import json
import re

import pytest
from django.apps.registry import Apps
from django.core.management import CommandError, call_command
from django.db import IntegrityError, connection, transaction
from django.db.migrations.loader import MigrationLoader
from django.db.models import ProtectedError
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from audit.models import AuditEvent
from oauth.models import Client as OAuthClient
from oauth.models import Resource, Scope
from services.confidential_clients import create_confidential_client
from services.machine_clients import create_machine_client
from services.oidc import USERINFO_RESOURCE
from services.public_clients import create_public_client

pytestmark = pytest.mark.django_db

SHOP = "https://shop.example.com/api"
BLOG = "https://blog.example.com/api"
CALLBACK = "https://shop.example.com/callback"
LOOPBACK = "http://127.0.0.1:5123/callback"
EVENT = "client.site_resource_changed"


@pytest.fixture
def shop(db: None) -> Resource:
    resource = Resource.objects.create(name="Shop", url=SHOP)
    Scope.objects.create(resource=resource, name="login", description="login")
    return resource


def confidential(name: str = "Shop admin") -> OAuthClient:
    return create_confidential_client(name, [CALLBACK], actor="test").client


def public() -> OAuthClient:
    return create_public_client("Shop desktop", [LOOPBACK], login_info=False, actor="test")


def site_of(app: OAuthClient) -> str | None:
    found = OAuthClient.objects.select_related("site_resource").get(pk=app.pk)
    return None if found.site_resource is None else found.site_resource.url


def link(app: OAuthClient, *args: str) -> str:
    out = io.StringIO()
    call_command("clients", "site-resource", f"--client-id={app.client_id}", *args, stdout=out)
    return out.getvalue()


def events() -> list[dict[str, str | None]]:
    return [event.detail for event in AuditEvent.objects.filter(kind=EVENT).order_by("pk")]


def change_of(app: OAuthClient, url: str | None, previous: str | None) -> dict[str, str | None]:
    return {"client_id": app.client_id, "site_resource": url, "previous": previous}


def listed() -> dict[str, str]:
    """`clients list`, line by client_id."""
    out = io.StringIO()
    call_command("clients", "list", stdout=out)
    return {line.split("\t")[0]: line for line in out.getvalue().splitlines()}


# --- the command ------------------------------------------------------------------------------


@pytest.mark.parametrize("make", [confidential, public])
def test_command_links_lists_changes_and_unlinks(shop: Resource, make: object) -> None:
    assert callable(make)
    app: OAuthClient = make()
    Resource.objects.create(name="Blog", url=BLOG)
    assert site_of(app) is None
    assert "site_resource" not in listed()[app.client_id]

    assert SHOP in link(app, f"--resource={SHOP}")
    assert site_of(app) == SHOP
    assert f"\tsite_resource={SHOP}" in listed()[app.client_id]

    link(app, f"--resource={BLOG}")  # one only: the new one replaces the old
    assert site_of(app) == BLOG
    link(app, "--clear")
    assert site_of(app) is None

    assert events() == [
        change_of(app, SHOP, None),
        change_of(app, BLOG, SHOP),
        change_of(app, None, BLOG),
    ]
    assert AuditEvent.objects.filter(kind=EVENT, client_id=app.client_id).count() == 3


def test_command_records_nothing_when_nothing_changes(shop: Resource) -> None:
    app = confidential()
    link(app, "--clear")
    link(app, f"--resource={SHOP}")
    assert SHOP in link(app, f"--resource={SHOP}")
    assert events() == [change_of(app, SHOP, None)]


@pytest.mark.parametrize("kind", ["machine", "dcr", "cimd"])
def test_command_refuses_a_client_the_administrator_did_not_make_for_people(
    shop: Resource, kind: str
) -> None:
    if kind == "machine":
        app = create_machine_client("Shop batch", SHOP, ["login"], actor="test").client
    else:
        app = OAuthClient.objects.create(
            client_id=f"https://{kind}.example.com/client.json",
            name=kind,
            redirect_uris=[CALLBACK],
            registered_via=kind,
            created_at=timezone.now(),
        )
    with pytest.raises(CommandError, match="관리자가 등록한"):
        link(app, f"--resource={SHOP}")
    assert site_of(app) is None
    assert events() == []


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([f"--resource={USERINFO_RESOURCE}"], "로그인 정보용 내부 리소스"),
        (["--resource=https://unknown.example.com/api"], "리소스가 없습니다"),
        ([], "--resource"),
        ([f"--resource={SHOP}", "--clear"], "--resource"),
    ],
)
def test_command_refuses_the_request(shop: Resource, args: list[str], message: str) -> None:
    app = confidential()
    with pytest.raises(CommandError, match=message):
        link(app, *args)
    assert site_of(app) is None
    assert events() == []


def test_command_refuses_an_unknown_client(shop: Resource) -> None:
    with pytest.raises(CommandError, match="클라이언트가 없습니다"):
        call_command("clients", "site-resource", "--client-id=nobody", "--clear")


@pytest.mark.parametrize(
    "create",
    [
        ["create-confidential", "--name=Shop admin", f"--redirect-uri={CALLBACK}"],
        ["create-public", "--name=Shop desktop", f"--redirect-uri={LOOPBACK}"],
    ],
)
def test_create_command_links_at_once(shop: Resource, create: list[str]) -> None:
    out = io.StringIO()
    call_command("clients", *create, f"--site-resource={SHOP}", stdout=out)
    app = OAuthClient.objects.get()
    assert site_of(app) == SHOP
    assert f"site_resource: {SHOP}" in out.getvalue()
    assert events() == [change_of(app, SHOP, None)]


@pytest.mark.parametrize("url", [USERINFO_RESOURCE, "https://unknown.example.com/api"])
@pytest.mark.parametrize(
    "create",
    [
        ["create-confidential", "--name=Shop admin", f"--redirect-uri={CALLBACK}"],
        ["create-public", "--name=Shop desktop", f"--redirect-uri={LOOPBACK}"],
    ],
)
def test_create_command_makes_nothing_when_the_link_is_refused(
    shop: Resource, create: list[str], url: str
) -> None:
    with pytest.raises(CommandError):
        call_command("clients", *create, f"--site-resource={url}")
    assert not OAuthClient.objects.exists()
    assert events() == []


@pytest.mark.parametrize("action", ["site-resource", "create-confidential", "create-public"])
def test_command_help_says_why_an_owner_only_client_is_not_linked(
    action: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit):
        call_command("clients", action, "--help")
    text = re.sub(r"\s+", "", capsys.readouterr().out)
    assert "AI앱과함께쓰는리소스에잇지않는다" in text
    assert "사이트용리소스를따로만들어닫힘으로두고거기에잇는다" in text


def test_a_linked_resource_cannot_be_deleted(shop: Resource) -> None:
    app = confidential()
    link(app, f"--resource={SHOP}")
    with pytest.raises(ProtectedError):
        shop.delete()
    link(app, "--clear")
    shop.delete()
    assert not Resource.objects.filter(url=SHOP).exists()


# --- the admin --------------------------------------------------------------------------------


def change_url(app: OAuthClient) -> str:
    return reverse("admin:oauth_client_change", args=[app.pk])


def admin_form(app: OAuthClient, site: str) -> dict[str, str]:
    return {
        "name": app.name,
        "redirect_uris": json.dumps(app.redirect_uris),
        "post_logout_redirect_uris": "[]",
        "active": "on",
        "passkey_step_up": "on",
        "webhook_url": "",
        "site_resource": site,
    }


def test_admin_links_shows_and_unlinks_with_audit(logged_in_client: Client, shop: Resource) -> None:
    app = confidential()
    page = logged_in_client.get(change_url(app)).content.decode()
    assert 'name="site_resource"' in page
    assert "AI 앱과 함께 쓰는 리소스에 잇지 않는다" in page
    assert "사이트용 리소스를 따로 만들어 닫힘으로 두고 거기에 잇는다" in page
    select = page.split('name="site_resource"')[1].split("</select>")[0]
    assert SHOP in select
    assert USERINFO_RESOURCE not in select  # the internal resource is not offered

    saved = logged_in_client.post(change_url(app), admin_form(app, str(shop.pk)))
    assert saved.status_code == 302, saved.content
    assert site_of(app) == SHOP
    assert SHOP in logged_in_client.get(reverse("admin:oauth_client_changelist")).content.decode()

    assert logged_in_client.post(change_url(app), admin_form(app, str(shop.pk))).status_code == 302
    assert logged_in_client.post(change_url(app), admin_form(app, "")).status_code == 302
    assert site_of(app) is None
    assert events() == [change_of(app, SHOP, None), change_of(app, None, SHOP)]
    assert set(AuditEvent.objects.filter(kind=EVENT).values_list("actor", flat=True)) == {
        "farrar142"
    }


def test_admin_refuses_the_internal_resource(logged_in_client: Client) -> None:
    app = confidential()
    internal = Resource.objects.get(url=USERINFO_RESOURCE)
    refused = logged_in_client.post(change_url(app), admin_form(app, str(internal.pk)))
    assert refused.status_code == 200  # the form again, with the error
    assert site_of(app) is None
    assert events() == []


@pytest.mark.parametrize("kind", ["machine", "dcr", "cimd"])
def test_admin_offers_no_link_for_other_clients(
    logged_in_client: Client, shop: Resource, kind: str
) -> None:
    if kind == "machine":
        app = create_machine_client("Shop batch", SHOP, ["login"], actor="test").client
    else:
        app = OAuthClient.objects.create(
            client_id=f"https://{kind}.example.com/client.json",
            name=kind,
            redirect_uris=[CALLBACK],
            registered_via=kind,
            created_at=timezone.now(),
        )
    assert 'name="site_resource"' not in logged_in_client.get(change_url(app)).content.decode()
    form = admin_form(app, str(shop.pk)) if app.redirect_uris else {"name": app.name}
    logged_in_client.post(change_url(app), form)  # a forged field is ignored
    assert site_of(app) is None
    assert events() == []


def test_the_database_keeps_the_link_off_other_clients(shop: Resource) -> None:
    app = create_machine_client("Shop batch", SHOP, ["login"], actor="test").client
    with pytest.raises(IntegrityError), transaction.atomic():
        OAuthClient.objects.filter(pk=app.pk).update(site_resource=shop)


# --- the previous release, which does not know the column --------------------------------------

PREVIOUS = ("oauth", "0023_resource_member_access")


@pytest.fixture(scope="module")
def previous_release() -> Apps:
    """The models of the release before this one (its migration state), used against the schema
    of this one. A fixture: rendering them is not part of any test body."""
    apps: Apps = MigrationLoader(None).project_state(PREVIOUS).apps  # from the files alone
    apps.get_models()
    return apps


@pytest.mark.parametrize(
    ("via", "extra"),
    [
        ("dcr", {}),
        ("cimd", {"metadata_document": {"client_name": "x"}}),
    ],
)
def test_the_previous_release_registers_clients(
    previous_release: Apps, via: str, extra: dict[str, object]
) -> None:
    old_client = previous_release.get_model("oauth", "Client")
    assert "site_resource" not in {field.name for field in old_client._meta.get_fields()}
    created = old_client.objects.create(
        client_id=f"https://{via}.example.com/client.json",
        name=via,
        redirect_uris=[CALLBACK],
        registered_via=via,
        created_at=timezone.now(),
        **extra,
    )
    again = old_client.objects.get(pk=created.pk)
    again.name = "renamed"
    again.save()  # a CIMD refresh writes the whole row
    found = OAuthClient.objects.get(pk=created.pk)
    assert (found.name, found.site_resource, found.allows_members) == ("renamed", None, False)


def test_the_previous_release_saving_a_linked_client_keeps_the_link(
    shop: Resource, previous_release: Apps
) -> None:
    app = confidential()
    link(app, f"--resource={SHOP}")
    old_client = previous_release.get_model("oauth", "Client")
    seen = old_client.objects.get(pk=app.pk)
    seen.allows_members = True
    seen.save()  # the admin change form of the previous release writes every field it knows
    assert site_of(app) == SHOP


def test_a_client_inserted_without_allows_members_does_not_take_members(db: None) -> None:
    """The release that removes the column from the model (C) inserts without it."""
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO oauth_client (client_id, name, redirect_uris, kind, secret_hash,"
            " registered_via, created_at, active, passkey_step_up, webhook_url,"
            " allows_login_info, machine_scopes)"
            " VALUES ('later', 'later', '[]', 'public', '', 'dcr', NOW(), 1, 1, '', 0, '[]')"
        )
    assert OAuthClient.objects.get(client_id="later").allows_members is False
