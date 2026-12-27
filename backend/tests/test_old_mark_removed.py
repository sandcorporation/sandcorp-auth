"""The old "allows members" mark is gone: from the code (#237, spec #233, deploy C) and from the
database (#238, deploy D). The release before this one (C) runs beside this one during a deploy.
"""

import io
from pathlib import Path

import pytest
from django.apps.registry import Apps
from django.conf import settings
from django.core.management import CommandError, call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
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
# The release before this one (#237, deploy C): its migration state.
RELEASE_C = ("oauth", "0027_site_resource_help_text")
BEFORE_THE_DROP = ("oauth", "0028_client_active_admin_has_site")
DROP = "0029"
OPERATIONS = Path(__file__).resolve().parents[2] / "docs" / "operations.md"
CREATE = [
    ["create-confidential", "--name=Shop admin", f"--redirect-uri={CALLBACK}"],
    ["create-public", "--name=Shop desktop", f"--redirect-uri={LOOPBACK}"],
]


def confidential_client() -> OAuthClient:
    return create_confidential_client(
        "Shop admin", [CALLBACK], site_resource=a_site_resource(), actor="test"
    ).client


def client_columns() -> dict[str, tuple[str, str, str | None]]:
    """(type, nullable, default) of each column of `oauth_client`, read from the database."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT column_name, column_type, is_nullable, column_default "
            "FROM information_schema.columns "
            "WHERE table_schema = DATABASE() AND table_name = 'oauth_client'"
        )
        return {name: (kind, nullable, default) for name, kind, nullable, default in cursor}


def statements(*args: str) -> list[str]:
    out = io.StringIO()
    call_command("sqlmigrate", "oauth", *args, stdout=out)
    return [
        line
        for line in out.getvalue().splitlines()
        if line.strip() and not line.startswith("--") and line not in ("BEGIN;", "COMMIT;")
    ]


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


def test_taking_it_from_the_model_did_nothing_to_the_database() -> None:
    assert statements("0026") == []


def test_the_database_has_no_old_mark() -> None:
    assert COLUMN not in client_columns()


def test_the_drop_migration_drops_this_column_alone() -> None:
    assert statements(DROP) == [f"ALTER TABLE `oauth_client` DROP COLUMN `{COLUMN}`;"]


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
@pytest.mark.usefixtures("schema_back_at_head")
def test_going_back_makes_the_column_again_as_deploy_a_made_it() -> None:
    at_head = client_columns()
    MigrationExecutor(connection).migrate([BEFORE_THE_DROP])
    before_the_drop = client_columns()

    assert before_the_drop.pop(COLUMN) == ("tinyint(1)", "NO", "0")
    assert before_the_drop == at_head


def test_every_way_in_makes_a_client_without_the_column(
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

    assert set(OAuthClient.objects.values_list("client_id", flat=True)) == {
        dcr["client_id"],
        CIMD_URL,
        confidential.client_id,
        public.client_id,
    }


@pytest.fixture(scope="module")
def release_c() -> Apps:
    """The models of the previous release, used against the schema of this one. A fixture:
    rendering them is not part of any test body."""
    apps: Apps = MigrationLoader(None).project_state(RELEASE_C).apps  # from the files alone
    apps.get_models()
    return apps


def test_the_previous_release_reads_and_saves_this_releases_clients(release_c: Apps) -> None:
    ours = confidential_client()
    old_client = release_c.get_model("oauth", "Client")

    seen = old_client.objects.get(pk=ours.pk)
    seen.name = "renamed"
    seen.save()  # it writes every column it knows

    found = OAuthClient.objects.get(pk=ours.pk)
    assert (found.name, found.site_resource_id) == ("renamed", ours.site_resource_id)


@pytest.mark.parametrize(
    ("via", "extra"),
    [
        ("dcr", {}),
        ("cimd", {"metadata_document": {"client_name": "x"}}),
        ("admin", {"kind": "confidential", "secret_hash": "!"}),
    ],
)
def test_the_previous_release_registers_and_creates_clients(
    release_c: Apps, via: str, extra: dict[str, str | dict[str, str]]
) -> None:
    site = a_site_resource().pk if via == "admin" else None  # it links the one it makes (#244)
    old_client = release_c.get_model("oauth", "Client")

    created = old_client.objects.create(
        client_id=f"https://{via}.example.com/client.json",
        name=via,
        redirect_uris=[CALLBACK],
        registered_via=via,
        created_at=timezone.now(),
        site_resource_id=site,
        **extra,
    )
    again = old_client.objects.get(pk=created.pk)
    again.name = "renamed"
    again.save()  # a CIMD refresh writes the whole row

    found = OAuthClient.objects.get(pk=created.pk)
    assert (found.name, found.site_resource_id) == ("renamed", site)


def test_the_operations_doc_says_how_far_back_an_image_may_go() -> None:
    text = OPERATIONS.read_text()
    section = text.split("### 이전 이미지로 되돌리기")[1].split("\n### ")[0]

    assert "#237·#244의 이미지(배포 C)보다 앞선 이미지로는 되돌리지 않는다" in section
    assert "migrate oauth 0028 --fake" in section
    assert "이미지(배포 B)로 되돌릴 수 있다" not in text
