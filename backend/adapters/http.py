"""HTTP adapter: the one place services fetch a document from another host (CIMD).

Services call `get_http_client()`; tests swap in a fake with `set_http_client()`
(tests/conftest.py `fake_http`). Host name resolution lives here too so tests never touch DNS.
The real client goes through sandcorp-kit's outbound gate (`core.outbound.public`, #166): it
connects only to the address the caller checked (the kit's resolver is told that one address, so
there is no second lookup), never follows redirects and refuses a body over `max_bytes`, so the
caller can tell "too large" from "exactly the limit". The kit also insists on https, port 443
and a public address — a second line of defence behind `services.clients._check_url`.
"""

import socket
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Protocol

from sandcorp_kit.core.outbound import Limits, Network, OutboundFailed, OutboundRefused, public


@dataclass(frozen=True)
class FetchedDocument:
    status: int
    # Lower-cased header names.
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""


class FetchError(Exception):
    """The document could not be fetched at all (connection, timeout, TLS, bad URL)."""


class DocumentTooLarge(FetchError):
    """The response body is over the size limit (the service answers "document too large")."""


class HttpClient(Protocol):
    def resolve(self, host: str) -> list[str]:
        """Every IP address `host` resolves to. Raises FetchError when it does not resolve."""
        ...

    def fetch_json(
        self, url: str, *, address: str, max_bytes: int, timeout: float
    ) -> FetchedDocument:
        """GET the https `url` over a connection to `address` (an IP the caller already
        checked), never resolving the host name again. TLS SNI, certificate checking and the
        `Host` header still use the URL's host name. A body over `max_bytes` raises
        DocumentTooLarge."""
        ...


class KitHttpClient:
    """The real client: `getaddrinfo` for `resolve`, and the kit's public transmitter pinned to
    the checked address for `fetch_json`, so a DNS answer that changes between check and
    connect (DNS rebinding) cannot steer the request elsewhere. A 3xx comes back as its status
    with an empty body (`redirects=0`). `network` is the kit's resolver/connector seam: tests
    pass the kit's `FakeNetwork().network`."""

    def __init__(self, *, network: Network | None = None) -> None:
        self.network = network if network is not None else Network()

    def resolve(self, host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        except (OSError, UnicodeError) as error:
            raise FetchError(f"cannot resolve {host}") from error
        return sorted({str(info[4][0]) for info in infos})

    def fetch_json(
        self, url: str, *, address: str, max_bytes: int, timeout: float
    ) -> FetchedDocument:
        limits = Limits(connect=min(3.0, timeout), total=timeout, max_bytes=max_bytes, redirects=0)
        # The kit resolves once and pins the first answer; the answer is the checked address.
        network = replace(self.network, resolver=lambda host, port: [address])
        transmitter = public(limits, network=network)
        try:
            reply = transmitter.fetch(url, headers={"Accept": "application/json"})
        except OutboundFailed as error:
            if error.stage == "body" and error.reason == "too_large":
                raise DocumentTooLarge("document too large") from error
            raise FetchError(f"{error.stage}: {error.reason or 'failed'}") from error
        except OutboundRefused as error:
            raise FetchError(f"refused: {error.reason}") from error
        ok = 200 <= reply.status < 300
        return FetchedDocument(reply.status, reply.headers, reply.body if ok else b"")


_http_client: HttpClient = KitHttpClient()


def get_http_client() -> HttpClient:
    return _http_client


def set_http_client(client: HttpClient) -> HttpClient:
    """Install `client` and return the previous one so callers can restore it."""
    global _http_client
    previous, _http_client = _http_client, client
    return previous
