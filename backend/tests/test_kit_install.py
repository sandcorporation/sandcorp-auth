"""sandcorp-kit core is on in single-tenant mode; the app's own surface is untouched (#164)."""

import json

import pytest
from django.apps import apps
from django.core.management import call_command
from django.db import connection
from django.test import Client, override_settings

from tests.conftest import FrozenClock


@pytest.mark.django_db
def test_default_tenant_exists() -> None:
    from sandcorp_kit.core.context import current_tenant
    from sandcorp_kit.core.models import Tenant

    # Single mode: the one `default` tenant is made the first time the kit asks for it.
    assert current_tenant().slug == "default"
    assert current_tenant().pk == current_tenant().pk
    assert list(Tenant.objects.values_list("slug", flat=True)) == ["default"]


@pytest.mark.django_db
def test_kit_tables_migrated() -> None:
    config = apps.get_app_config("kit_core")
    assert config.name == "sandcorp_kit.core"
    tables = set(connection.introspection.table_names())
    assert {model._meta.db_table for model in config.get_models()} <= tables
    assert "kit_core_tenant" in tables and "kit_core_outbox" in tables


@pytest.mark.django_db
def test_existing_endpoints_unchanged(client: Client, frozen_clock: FrozenClock) -> None:
    discovery = client.get("/.well-known/openid-configuration")
    assert discovery.status_code == 200
    metadata = discovery.json()
    assert metadata["issuer"] == "https://auth.sandcorp.co.kr"
    assert metadata["jwks_uri"] == "https://auth.sandcorp.co.kr/.well-known/jwks.json"
    assert metadata["code_challenge_methods_supported"] == ["S256"]

    jwks = client.get("/.well-known/jwks.json")
    assert jwks.status_code == 200
    assert json.loads(jwks.content)["keys"] == []  # no signing key made: same empty document

    # The kit's own health URLs are not routed before the worker exists (#170).
    assert client.get("/healthz").status_code == 404
    assert client.get("/readyz").status_code == 404


@pytest.mark.django_db
def test_health_endpoint_unchanged(client: Client, frozen_clock: FrozenClock) -> None:
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "db": "ok", "time": "2026-01-01T00:00:00Z"}


def test_system_checks_pass() -> None:
    # `manage.py check` (and so `migrate`) stops on a kit setting error such as the mail guard
    # (`kit_core.E141`). pytest-django swaps in the in-memory mail backend for every test, so put
    # the real setting back for this run of the checks.
    from config import settings as production

    with override_settings(MAILERS=production.MAILERS):
        call_command("check")
