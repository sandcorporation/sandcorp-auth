"""`cimd-fetch.json` against the app's CIMD path (#168): `services.clients.find_client` with the
real `KitHttpClient` on the kit's `FakeNetwork` (DNS and replies come from the vector, no real
network).

Only the verdict and the reason's class are compared: the app names its rejection in its own
words (the audit event `client.cimd_rejected`), the vector in the kit's."""

import ipaddress
import json
import urllib.parse
from typing import Any

import pytest
from sandcorp_kit.core.outbound.testing import FakeNetwork

from adapters.http import FetchError, KitHttpClient, set_http_client
from audit.models import AuditEvent
from services import audit
from services.clients import find_client
from tests.conftest import FrozenClock
from tests.kit_vectors import Case, cases, check, load

VECTOR = load("cimd-fetch.json")
FIXTURES = VECTOR["fixtures"]
KEYS = {"url", "dns", "replies", "document", "was"}

pytestmark = pytest.mark.django_db

# Vector reason → fragments of the app's reason that mean the same thing.
REASONS: dict[str, tuple[str, ...]] = {
    "url": ("not https", "malformed URL", "URL has no", "URL carries", "fragment", "port other"),
    "dns": ("does not resolve",),
    "address": ("non-public address", "IP literal"),
    "redirects": ("HTTP status 3",),
    "too_large": ("too large",),
    "timeout": ("fetch failed",),
    "content_type": ("content type",),
    "status": ("HTTP status",),
    "client_id": ("client_id does not match",),
    "redirect_uris": ("redirect",),
    "auth_method": ("auth_method",),
}


class VectorHttp(KitHttpClient):
    """The real adapter, with name resolution answered from the vector's DNS table."""

    def __init__(self, net: FakeNetwork) -> None:
        super().__init__(network=net.network)
        self.net = net

    def resolve(self, host: str) -> list[str]:
        try:
            return sorted(self.net.resolve(host, 443))
        except OSError as error:
            raise FetchError(f"cannot resolve {host}") from error


def build(case: Case, url: str) -> tuple[FakeNetwork, dict[str, Any]]:  # Any: JSON
    dns: dict[str, Any] = {**FIXTURES["dns"], **case.get("dns", {})}  # Any: JSON
    document = {**FIXTURES["document"], **case.get("document", {})}
    net = FakeNetwork(dns)
    replies: dict[str, Any] = {url: {"status": 200}, **case.get("replies", {})}  # Any: JSON
    for at, reply in replies.items():
        answer = dns.get(urllib.parse.urlsplit(at).hostname or "")
        if not answer:
            continue
        net.reply(
            at,
            ip=answer[0],
            status=int(reply["status"]),
            headers={**FIXTURES["headers"], **reply.get("headers", {})},
            body=json.dumps(document).encode() + b" " * int(reply.get("pad_bytes", 0)),
            seconds=float(reply.get("seconds", 0.1)),
            fail="connect" if reply.get("timeout") else None,
            reason="timeout",
        )
    return net, document


@pytest.mark.parametrize("case", cases(VECTOR, KEYS))
def test_case(case: Case, frozen_clock: FrozenClock) -> None:
    check("cimd", case["name"], lambda: run(case))


def rejection_reason(url: str) -> str | None:
    event = AuditEvent.objects.filter(kind=audit.CLIENT_CIMD_REJECTED).order_by("-pk").first()
    return None if event is None else str(event.detail["reason"])


def run(case: Case) -> None:
    url = case.get("url", FIXTURES["url"])
    net, document = build(case, url)
    previous = set_http_client(VectorHttp(net))
    try:
        found = find_client(url)
    finally:
        set_http_client(previous)
    expect = case["expect"]
    if expect["accepted"]:
        assert found is not None, rejection_reason(url)
        assert found.redirect_uris == document["redirect_uris"]
    else:
        assert found is None, "the app accepted a document the vector rejects"
        reason = rejection_reason(url)
        if reason is None:  # not even a CIMD-shaped client_id (http scheme): no document fetch
            assert expect["reason"] == "url"
        else:
            # The app never follows a 3xx, so a vector that hides its reason behind a redirect
            # ("address" after a hop) is rejected by the 3xx itself, which is the same verdict.
            parts = REASONS[expect["reason"]]
            if "replies" in case and expect["reason"] == "address":
                parts += ("HTTP status 3",)
            assert any(part in reason for part in parts), (
                f"app reason {reason!r} is not the vector's {expect['reason']!r}"
            )
    good = {"93.184.215.14", "93.184.215.15"}
    if expect["accepted"]:
        good |= {ip for answer in case.get("dns", {}).values() for ip in answer or []}
    allowed = {ipaddress.ip_address(ip) for ip in good}
    for ip in net.connections:  # a blocked address is never connected to
        assert ipaddress.ip_address(ip) in allowed
