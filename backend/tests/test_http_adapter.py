"""The real CIMD HTTP adapter (`KitHttpClient`) on the kit's outbound gate, run against the kit's
`FakeNetwork` (no real network): the connection goes only to the address the caller checked,
the name is never resolved again, SNI/`Host` stay the URL's host name, redirects are not
followed, and a body over the limit is `DocumentTooLarge`."""

import ipaddress
import socket
import ssl

import pytest
from sandcorp_kit.core.outbound.testing import FakeNetwork

from adapters.http import DocumentTooLarge, FetchError, KitHttpClient

HOST = "app.example"
ADDRESS = "93.184.215.14"
URL = f"https://{HOST}/client.json?v=1"


def make(net: FakeNetwork) -> KitHttpClient:
    return KitHttpClient(network=net.network)


def test_connects_to_the_pinned_address_with_original_name() -> None:
    net = FakeNetwork({HOST: ["10.0.0.9"]})  # what DNS would say: never used
    net.reply(
        "https://app.example/client.json",
        ip=ADDRESS,
        body=b'{"ok": true}',
        headers={"Content-Type": "application/json", "Cache-Control": "max-age=60"},
    )

    fetched = make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5)

    assert fetched.status == 200
    assert fetched.body == b'{"ok": true}'
    assert fetched.headers["content-type"] == "application/json"
    assert fetched.headers["cache-control"] == "max-age=60"
    assert [call.ip for call in net.calls] == [ADDRESS]
    assert net.calls[0].host == HOST  # SNI, certificate name and Host
    assert net.calls[0].port == 443
    assert net.calls[0].target == "/client.json?v=1"
    assert dict(net.calls[0].headers)["Accept"] == "application/json"


def test_address_is_the_only_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    lookups: list[str] = []

    def record(host: str, *args: object, **kwargs: object) -> list[object]:
        lookups.append(host)
        return []

    monkeypatch.setattr(socket, "getaddrinfo", record)
    net = FakeNetwork({HOST: ["127.0.0.1"]})  # a rebinding answer, if anything asked DNS
    net.reply("https://app.example/client.json", ip=ADDRESS, body=b"{}")

    make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5)

    assert net.resolved == []  # the kit's fake resolver was replaced by the checked address
    assert lookups == []
    assert net.connections == [ADDRESS]


def test_connect_uses_an_ipv6_address_as_given() -> None:
    v6 = "2606:2800:21f:cb07:6820:80da:af6b:8b2c"
    net = FakeNetwork()
    net.reply("https://app.example/client.json", ip=v6, body=b"{}")

    make(net).fetch_json(URL, address=v6, max_bytes=100, timeout=5)

    assert [ipaddress.ip_address(call.ip) for call in net.calls] == [ipaddress.ip_address(v6)]


def test_redirects_are_not_followed() -> None:
    net = FakeNetwork()
    net.reply(
        "https://app.example/client.json",
        ip=ADDRESS,
        status=302,
        headers={"Location": "https://127.0.0.1/client.json"},
        body=b"moved",
    )

    fetched = make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5)

    assert fetched.status == 302
    assert fetched.body == b""
    assert len(net.calls) == 1


def test_non_success_status_has_no_body() -> None:
    net = FakeNetwork()
    net.reply("https://app.example/client.json", ip=ADDRESS, status=500, body=b"oops")

    fetched = make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5)

    assert (fetched.status, fetched.body) == (500, b"")


def test_a_body_at_the_limit_is_read_and_one_byte_over_is_too_large() -> None:
    net = FakeNetwork()
    net.reply("https://app.example/client.json", ip=ADDRESS, body=b"x" * 100)
    assert len(make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5).body) == 100

    net.reply("https://app.example/client.json", ip=ADDRESS, body=b"x" * 101)
    with pytest.raises(DocumentTooLarge):
        make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5)


def test_too_large_raises_document_too_large() -> None:
    net = FakeNetwork()
    net.reply("https://app.example/client.json", ip=ADDRESS, body=b"x" * 5000)

    with pytest.raises(DocumentTooLarge) as caught:
        make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5)

    assert isinstance(caught.value, FetchError)


@pytest.mark.parametrize(
    "url",
    ["http://app.example/client.json", "https://app.example:8443/client.json"],
)
def test_non_https_and_non_443_urls_are_refused_without_connecting(url: str) -> None:
    net = FakeNetwork()
    net.reply(url, ip=ADDRESS, body=b"{}")

    with pytest.raises(FetchError):
        make(net).fetch_json(url, address=ADDRESS, max_bytes=1, timeout=1)

    assert net.calls == []


def test_a_non_public_address_is_refused_even_if_the_caller_passes_it() -> None:
    net = FakeNetwork()
    net.reply("https://app.example/client.json", ip="127.0.0.1", body=b"{}")

    with pytest.raises(FetchError):
        make(net).fetch_json(URL, address="127.0.0.1", max_bytes=100, timeout=5)

    assert net.calls == []


def test_unreachable_server_is_a_fetch_error() -> None:
    net = FakeNetwork()  # nothing answers at ADDRESS: connection refused

    with pytest.raises(FetchError):
        make(net).fetch_json(URL, address=ADDRESS, max_bytes=100, timeout=5)


def test_default_tls_checks_the_certificate_against_the_host_name() -> None:
    context = KitHttpClient().network.connector.tls_context()  # type: ignore[attr-defined]
    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED
