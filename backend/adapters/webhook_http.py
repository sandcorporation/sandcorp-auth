"""HTTP for outgoing webhooks (#39): one POST of a signed JSON body to a client's webhook URL.

The URL is set by the operator (admin, `clients webhook`), not by the client itself. The request
goes through sandcorp-kit's outbound gate (`core.outbound.public`, #169): https, port 443 and a
public address only, redirects not followed (a 3xx is a failed delivery). Any answer comes back
as its status; a URL the gate refuses raises WebhookRefused, and any other failure to get an
answer raises FetchError.

The Outbox handler (`services.webhook_outbox`) and the old table's sender
(`services.webhooks.deliver_due`) call `get_webhook_http()`; tests install a fake with
`set_webhook_http()` (tests/conftest.py `fake_webhooks`, autouse, so no test ever reaches a real
host).
"""

from collections.abc import Mapping
from typing import Protocol

from sandcorp_kit.core.outbound import Limits, Network, OutboundFailed, OutboundRefused, public

from adapters.http import FetchError


class WebhookRefused(FetchError):
    """The kit's outbound gate would not send the request at all (not https, port other than
    443, a non-public address): no byte left, and trying again gives the same answer, so the
    Outbox row ends at once instead of being retried."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"refused: {reason}")
        self.reason = reason


class WebhookHttp(Protocol):
    def post(self, url: str, body: bytes, *, headers: Mapping[str, str]) -> int:
        """POST `body` (JSON) to the https `url`; return the response status. Raises
        WebhookRefused when the gate refuses the URL, FetchError when no answer came."""
        ...


class KitWebhookHttp:
    """The real client: the kit's public transmitter (`Limits.API`: 3 s to connect, 30 s in
    all). Redirects are not followed (a 3xx comes back as its status). The URL is set by the
    operator, so there is no address pinning as in `http.py` — the kit resolves once, checks
    every address and connects to one of them. `network` is the kit's resolver/connector seam;
    tests pass the kit's `FakeNetwork().network`."""

    def __init__(self, *, network: Network | None = None) -> None:
        self.network = network

    def post(self, url: str, body: bytes, *, headers: Mapping[str, str]) -> int:
        request_headers = {"Content-Type": "application/json", **headers}
        try:
            reply = public(Limits.API, network=self.network).fetch(
                url, method="POST", body=body, headers=request_headers
            )
        except OutboundRefused as error:
            raise WebhookRefused(error.reason) from error
        except OutboundFailed as error:
            raise FetchError(f"{error.stage}: {error.reason or 'failed'}") from error
        return reply.status


_webhook_http: WebhookHttp = KitWebhookHttp()


def get_webhook_http() -> WebhookHttp:
    return _webhook_http


def set_webhook_http(client: WebhookHttp) -> WebhookHttp:
    """Install `client` and return the previous one so callers can restore it."""
    global _webhook_http
    previous, _webhook_http = _webhook_http, client
    return previous
