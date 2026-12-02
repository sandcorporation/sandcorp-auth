"""`manage.py webhooks check-urls` (#166): which webhook URLs the kit's outbound gate would refuse.
The gate allows https on port 443 to public addresses only; a URL it would block has to move
before webhooks are sent through it."""

import io

import pytest
from django.core.management import CommandError, call_command

from services.confidential_clients import create_confidential_client
from services.webhooks import set_webhook
from tests.conftest import FakeHttp

pytestmark = pytest.mark.django_db


def client_with_webhook(name: str, url: str) -> str:
    client = create_confidential_client(name, ["https://site.example/cb"], actor="test").client
    set_webhook(client, url=url, rotate_secret=False, actor="test")
    return client.client_id


def run_check() -> tuple[dict[str, str], bool]:
    out = io.StringIO()
    failed = False
    try:
        call_command("webhooks", "check-urls", stdout=out)
    except CommandError as error:
        failed = error.returncode == 1
    lines = [line.split("\t") for line in out.getvalue().splitlines()]
    return {client_id: verdict for client_id, verdict in lines}, failed


def test_check_urls_flags_private_and_non_443(fake_http: FakeHttp) -> None:
    fake_http.addresses["private.example"] = ["10.0.0.5"]
    fake_http.addresses["loopback.example"] = ["127.0.0.1"]
    fake_http.addresses["mixed.example"] = ["93.184.215.14", "192.168.1.10"]
    fake_http.addresses["nodns.example"] = []
    ok = client_with_webhook("ok", "https://ok.example/hook")
    private = client_with_webhook("private", "https://private.example/hook")
    loopback = client_with_webhook("loopback", "https://loopback.example/hook")
    mixed = client_with_webhook("mixed", "https://mixed.example/hook")
    port = client_with_webhook("port", "https://ok.example:8443/hook")
    nodns = client_with_webhook("nodns", "https://nodns.example/hook")
    literal = client_with_webhook("literal", "https://10.1.2.3/hook")
    create_confidential_client("no webhook", ["https://site.example/cb"], actor="test")

    verdicts, failed = run_check()

    assert failed is True
    assert verdicts == {
        ok: "OK",
        private: "BLOCKED(private_address)",
        loopback: "BLOCKED(private_address)",
        mixed: "BLOCKED(private_address)",
        port: "BLOCKED(port)",
        nodns: "BLOCKED(dns)",
        literal: "BLOCKED(private_address)",
    }
    assert fake_http.fetched == []  # only name resolution, never a request


def test_check_urls_passes_when_every_url_is_public_443(fake_http: FakeHttp) -> None:
    first = client_with_webhook("a", "https://news.sandcorp.co.kr/auth/webhook")
    second = client_with_webhook("b", "https://sandcorp.co.kr:443/auth/webhook")

    verdicts, failed = run_check()

    assert failed is False
    assert verdicts == {first: "OK", second: "OK"}


def test_check_urls_with_no_webhooks_prints_nothing(fake_http: FakeHttp) -> None:
    create_confidential_client("none", ["https://site.example/cb"], actor="test")

    assert run_check() == ({}, False)
