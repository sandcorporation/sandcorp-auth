"""The real webhook HTTP adapter (`KitWebhookHttp`, #169) on the kit's outbound gate, run against
the kit's `FakeNetwork` (no real network): one signed POST, no redirects followed, and a URL the
gate refuses (private address, port other than 443, not https) sends zero bytes."""

import pytest
from sandcorp_kit.core.outbound.testing import FakeNetwork

from adapters.http import FetchError
from adapters.webhook_http import KitWebhookHttp, WebhookRefused

HOST = "hook.example"
ADDRESS = "93.184.215.14"
URL = f"https://{HOST}/auth/webhook"
BODY = b'{"id":"E1","type":"user.deleted"}'
HEADERS = {"X-Sandcorp-Signature": "t=1,v1=ab", "User-Agent": "sandcorp-auth-webhook/1"}


def make(net: FakeNetwork) -> KitWebhookHttp:
    return KitWebhookHttp(network=net.network)


def test_posts_the_body_with_the_signature_headers_and_returns_the_status() -> None:
    net = FakeNetwork({HOST: [ADDRESS]})
    net.reply(URL, status=204)

    assert make(net).post(URL, BODY, headers=HEADERS) == 204

    (call,) = net.calls
    assert (call.ip, call.host, call.port, call.method) == (ADDRESS, HOST, 443, "POST")
    assert call.target == "/auth/webhook"
    assert call.body == BODY
    sent = dict(call.headers)
    assert sent["Content-Type"] == "application/json"
    assert sent["X-Sandcorp-Signature"] == "t=1,v1=ab"
    assert sent["User-Agent"] == "sandcorp-auth-webhook/1"


@pytest.mark.parametrize("status", [301, 302, 404, 500])
def test_any_answer_comes_back_as_its_status_and_a_redirect_is_not_followed(status: int) -> None:
    net = FakeNetwork({HOST: [ADDRESS]})
    net.reply(URL, status=status, headers={"Location": "https://127.0.0.1/x"})

    assert make(net).post(URL, BODY, headers=HEADERS) == status
    assert len(net.calls) == 1


@pytest.mark.parametrize(
    ("url", "dns", "reason"),
    [
        (URL, ["10.0.0.5"], "private_address"),
        (URL, ["93.184.215.14", "192.168.1.10"], "private_address"),
        (f"https://{HOST}:8443/hook", [ADDRESS], "port"),
        (f"http://{HOST}/hook", [ADDRESS], "scheme"),
        ("https://10.1.2.3/hook", [], "private_address"),
    ],
)
def test_the_gate_refuses_before_any_byte_is_sent(url: str, dns: list[str], reason: str) -> None:
    net = FakeNetwork({HOST: dns})

    with pytest.raises(WebhookRefused) as refused:
        make(net).post(url, BODY, headers=HEADERS)

    assert refused.value.reason == reason
    assert isinstance(refused.value, FetchError)
    assert net.calls == [] and net.connections == []


@pytest.mark.parametrize("stage", ["connect", "tls", "send", "body"])
def test_a_failed_attempt_is_a_plain_fetch_error_not_a_refusal(stage: str) -> None:
    net = FakeNetwork({HOST: [ADDRESS]})
    net.reply(URL, fail=stage)  # type: ignore[arg-type]

    with pytest.raises(FetchError) as failed:
        make(net).post(URL, BODY, headers=HEADERS)

    assert not isinstance(failed.value, WebhookRefused)


def test_a_name_that_does_not_resolve_is_a_fetch_error() -> None:
    net = FakeNetwork({HOST: None})

    with pytest.raises(FetchError) as failed:
        make(net).post(URL, BODY, headers=HEADERS)

    assert not isinstance(failed.value, WebhookRefused)
    assert net.calls == []
