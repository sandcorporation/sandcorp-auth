"""The database refuses an active confidential or public client the administrator registered
without a site resource (#245, spec #233 「반드시 잇기」, deploy D). Every write here goes to the
table through the ORM, not through a service.
"""

from collections.abc import Iterator

import pytest
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.migrations.operations import AddConstraint, RunSQL
from django.utils import timezone

from oauth.models import Client as OAuthClient
from oauth.models import Resource
from tests.conftest import a_site_resource

pytestmark = pytest.mark.django_db

CONSTRAINT = "oauth_client_active_admin_has_site"
BEFORE = ("oauth", "0027_site_resource_help_text")
CONSTRAINED = ("oauth", "0028_client_active_admin_has_site")
NEEDS_A_SITE = ["confidential", "public"]
# (registered_via, kind) of every client that may stay without one, active or not.
NEEDS_NONE = [
    ("admin", "machine"),
    ("dcr", "public"),
    ("cimd", "public"),
]


def a_row(via: str, kind: str, *, active: bool, site: Resource | None) -> OAuthClient:
    return OAuthClient(
        client_id=f"{via}-{kind}-{int(active)}",
        name="row",
        kind=kind,
        registered_via=via,
        active=active,
        site_resource=site,
        created_at=timezone.now(),
    )


def refused_by_the_constraint() -> pytest.RaisesExc[IntegrityError]:
    return pytest.raises(IntegrityError, match=CONSTRAINT)


@pytest.mark.parametrize("kind", NEEDS_A_SITE)
def test_an_insert_without_a_site_resource_is_refused(kind: str) -> None:
    row = a_row("admin", kind, active=True, site=None)
    with refused_by_the_constraint(), transaction.atomic():
        OAuthClient.objects.bulk_create([row])
    assert not OAuthClient.objects.exists()


@pytest.mark.parametrize("kind", NEEDS_A_SITE)
def test_emptying_the_link_of_an_active_one_is_refused(kind: str) -> None:
    site = a_site_resource()
    OAuthClient.objects.bulk_create([a_row("admin", kind, active=True, site=site)])
    with refused_by_the_constraint(), transaction.atomic():
        OAuthClient.objects.update(site_resource=None)
    assert OAuthClient.objects.get().site_resource == site


@pytest.mark.parametrize("kind", NEEDS_A_SITE)
def test_turning_an_unlinked_one_on_is_refused(kind: str) -> None:
    OAuthClient.objects.bulk_create([a_row("admin", kind, active=False, site=None)])
    with refused_by_the_constraint(), transaction.atomic():
        OAuthClient.objects.update(active=True)
    assert OAuthClient.objects.get().active is False


@pytest.mark.parametrize(("via", "kind"), [("dcr", "public"), ("cimd", "public")])
def test_taking_an_unlinked_row_over_as_the_administrators_is_refused(via: str, kind: str) -> None:
    OAuthClient.objects.bulk_create([a_row(via, kind, active=True, site=None)])
    with refused_by_the_constraint(), transaction.atomic():
        OAuthClient.objects.update(registered_via="admin")


@pytest.mark.parametrize("kind", NEEDS_A_SITE)
def test_an_inactive_one_stays_without_a_site_resource(kind: str) -> None:
    OAuthClient.objects.bulk_create([a_row("admin", kind, active=False, site=None)])
    OAuthClient.objects.update(name="renamed", site_resource=None)
    assert OAuthClient.objects.get().name == "renamed"


@pytest.mark.parametrize("kind", NEEDS_A_SITE)
def test_an_active_one_turns_off_and_then_loses_its_link(kind: str) -> None:
    OAuthClient.objects.bulk_create([a_row("admin", kind, active=True, site=a_site_resource())])
    OAuthClient.objects.update(active=False)
    OAuthClient.objects.update(site_resource=None)
    assert OAuthClient.objects.get().site_resource is None


@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize(("via", "kind"), NEEDS_NONE)
def test_machine_and_self_registered_clients_need_no_site_resource(
    via: str, kind: str, active: bool
) -> None:
    OAuthClient.objects.bulk_create([a_row(via, kind, active=active, site=None)])
    OAuthClient.objects.update(active=True, site_resource=None)
    assert OAuthClient.objects.get().site_resource is None


# --- the two migrations -------------------------------------------------------------------------


def test_the_constraint_and_the_column_drop_are_separate_migrations_in_that_order() -> None:
    loader = MigrationExecutor(connection).loader
    constraint = loader.get_migration(*CONSTRAINED)
    drop = loader.get_migration("oauth", "0029_drop_client_allows_members_column")

    assert constraint.dependencies == [BEFORE]
    [added] = constraint.operations
    assert isinstance(added, AddConstraint) and added.constraint.name == CONSTRAINT

    assert drop.dependencies == [CONSTRAINED]
    [dropped] = drop.operations
    assert isinstance(dropped, RunSQL)


def oauth_client_columns() -> set[str]:
    with connection.cursor() as cursor:
        described = connection.introspection.get_table_description(cursor, "oauth_client")
    return {column.name for column in described}


def recorded_oauth_migrations() -> set[str]:
    loader = MigrationExecutor(connection).loader
    return {name for app, name in loader.applied_migrations if app == "oauth"}


@pytest.fixture
def violating_row_before_the_constraint(schema_back_at_head: None) -> Iterator[None]:
    """The schema as deploy C left it, holding an active administrator's client without a link."""
    MigrationExecutor(connection).migrate([BEFORE])
    old = MigrationExecutor(connection).loader.project_state(BEFORE).apps
    old.get_model("oauth", "Client").objects.create(
        client_id="unlinked",
        name="unlinked",
        kind="confidential",
        registered_via="admin",
        created_at=timezone.now(),
    )
    yield
    OAuthClient.objects.all().delete()  # the row would stop the way back to head


@pytest.mark.django_db(transaction=True, serialized_rollback=True)
@pytest.mark.usefixtures("violating_row_before_the_constraint")
def test_a_violating_row_stops_the_migration_and_keeps_the_row_and_the_column() -> None:
    with pytest.raises(IntegrityError, match=CONSTRAINT):
        call_command("migrate", "oauth", verbosity=0, skip_checks=True)

    with connection.cursor() as cursor:
        cursor.execute("SELECT client_id, active, site_resource_id FROM oauth_client")
        assert cursor.fetchall() == (("unlinked", 1, None),)  # not fixed up
    assert "allows_members" in oauth_client_columns()
    assert not {CONSTRAINED[1], "0029_drop_client_allows_members_column"} & (
        recorded_oauth_migrations()
    )
