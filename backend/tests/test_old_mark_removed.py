"""The old "allows members" mark is gone from the code (#237, spec #233, deploy C); its database
column stays until deploy D, so the release before this one (#236) runs beside this one.

The column is named here (and in `tests/test_site_resources.py`) only because it is still in the
database.
"""

import io

import pytest
from django.apps.registry import Apps
from django.conf import settings
from django.core.management import CommandError, call_command
from django.db import connection
from django.db.migrations.loader import MigrationLoader
from django.test import Client
from django.utils import timezone

from oauth.models import Client as OAuthClient
from services.clients import find_client
from services.confidential_clients import create_confidential_client
from services.public_clients import create_public_client
from tests.conftest import CIMD_URL, FakeHttp, a_site_resource, cimd_document, register

pytestmark = pytest.mark.django_db

CALLBACK = "https://shop.example.com/callback"
LOOPBACK = "http://127.0.0.1:5123/callback"
ADMIN_CLIENTS = f"/{settings.ADMIN_PATH}oauth/client/"
COLUMN = "allows_members"
# The release before this one (#236, deploy B): its migration state.
RELEASE_B = ("oauth", "0025_member_decision_help_texts")
CREATE = [
    ["create-confidential", "--name=Shop admin", f"--redirect-uri={CALLBACK}"],
    ["create-public", "--name=Shop desktop", f"--redirect-uri={LOOPBACK}"],
]


def confidential_client() -> OAuthClient:
    return create_confidential_client(
        "Shop admin", [CALLBACK], site_resource=a_site_resource(), actor="test"
    ).client


def column_values() -> dict[str, int]:
    """The kept column, client_id by client_id, read without the model."""
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT client_id, {COLUMN} FROM oauth_client")
        return dict(cursor.fetchall())


def test_the_model_has_no_old_mark() -> None:
    assert COLUMN not in {field.name for field in OAuthClient._meta.get_fields()}


def test_the_clients_command_has_no_members_action() -> None:
    with pytest.raises(CommandError, match="invalid choice"):
        call_command("clients", "members", "--client-id=x", "--allow")


@pytest.mark.parametrize("create", CREATE)
def test_the_create_commands_take_no_allow_members(create: list[str]) -> None:
    site = f"--site-resource={a_site_resource().url}"
    with pytest.raises(CommandError, match="--allow-members"):
        call_command("clients", *create, site, "--allow-members")
    assert not OAuthClient.objects.exists()


def test_the_client_list_says_nothing_of_the_mark() -> None:
    confidential_client()
    out = io.StringIO()
    call_command("clients", "list", stdout=out)
    assert "Shop admin" in out.getvalue()
    assert "members=" not in out.getvalue()


def test_the_admin_shows_no_mark(logged_in_client: Client) -> None:
    app = confidential_client()
    changelist = logged_in_client.get(ADMIN_CLIENTS).content.decode()
    change = logged_in_client.get(f"{ADMIN_CLIENTS}{app.pk}/change/").content.decode()
    for page in (changelist, change):
        assert COLUMN not in page
        assert "옛 일반 사용자 허용" not in page


def test_the_compare_command_is_gone() -> None:
    with pytest.raises(CommandError, match="Unknown command"):
        call_command("compare_member_rules")


def test_the_migration_does_nothing_to_the_database() -> None:
    out = io.StringIO()
    call_command("sqlmigrate", "oauth", "0026", stdout=out)
    statements = [
        line
        for line in out.getvalue().splitlines()
        if line.strip() and not line.startswith("--") and line not in ("BEGIN;", "COMMIT;")
    ]
    assert statements == []


def test_new_clients_of_every_way_in_leave_the_kept_column_off(
    client: Client, fake_http: FakeHttp
) -> None:
    status, dcr = register(client)
    assert status == 201, dcr
    fake_http.put_json(CIMD_URL, cimd_document(CIMD_URL))
    assert find_client(CIMD_URL) is not None
    confidential = confidential_client()
    public = create_public_client(
        "Shop desktop",
        [LOOPBACK],
        login_info=False,
        site_resource=a_site_resource(),
        actor="test",
    )

    assert column_values() == {
        dcr["client_id"]: 0,
        CIMD_URL: 0,
        confidential.client_id: 0,
        public.client_id: 0,
    }


@pytest.fixture(scope="module")
def release_b() -> Apps:
    """The models of the previous release, used against the schema of this one. A fixture:
    rendering them is not part of any test body."""
    apps: Apps = MigrationLoader(None).project_state(RELEASE_B).apps  # from the files alone
    apps.get_models()
    return apps


def test_the_previous_release_reads_and_writes_this_releases_clients(release_b: Apps) -> None:
    ours = confidential_client()
    old_client = release_b.get_model("oauth", "Client")

    seen = old_client.objects.get(pk=ours.pk)  # it selects the kept column
    assert (seen.name, seen.allows_members) == ("Shop admin", False)
    seen.name = "renamed"
    seen.save()  # it writes every column it knows
    assert OAuthClient.objects.get(pk=ours.pk).name == "renamed"

    theirs = old_client.objects.create(
        client_id="https://old.example.com/client.json",
        name="old",
        redirect_uris=[CALLBACK],
        registered_via="cimd",
        created_at=timezone.now(),
    )
    assert OAuthClient.objects.get(pk=theirs.pk).name == "old"
    assert column_values() == {ours.client_id: 0, theirs.client_id: 0}
