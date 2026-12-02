"""Webhooks on the kit's Outbox (#169) and `manage.py webhooks check-urls` (#166).

Sending: `enqueue_user_*` writes one `auth.webhook` Outbox row per client (in the caller's
transaction); the kit worker (`worker.run_once`) hands the row to `AuthWebhookHandler`, which signs
and POSTs through the outbound gate. `check-urls` lists which webhook URLs the gate would refuse:
https on port 443 to public addresses only."""

import io
import json
import logging
from datetime import UTC, datetime, timedelta

import pytest
from django.core.management import CommandError, call_command
from django.db import transaction
from sandcorp_kit.core import outbox, worker
from sandcorp_kit.core.models import Outbox

from adapters.http import FetchError
from adapters.webhook_http import WebhookRefused
from oauth.models import Client, WebhookDelivery
from services.confidential_clients import create_confidential_client
from services.webhook_outbox import AuthWebhookHandler, rollback_export
from services.webhooks import (
    EVENT_HEADER,
    SIGNATURE_HEADER,
    InvalidWebhookUrl,
    deliver_due,
    enqueue_user_deleted,
    enqueue_user_merged,
    set_webhook,
    sign,
    webhook_secret,
)
from tests.conftest import FakeHttp, FakeWebhooks, FrozenClock

pytestmark = pytest.mark.django_db

TOPIC = "auth.webhook"
HOOK = "https://hook.example/auth/webhook"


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
    port = client_with_webhook("port", "https://ok.example/hook")
    # set_webhook now refuses another port: this one was set before it did.
    Client.objects.filter(client_id=port).update(webhook_url="https://ok.example:8443/hook")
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


# --- the Outbox (#169) -----------------------------------------------------------------------


def hooked(name: str = "site", url: str = HOOK) -> tuple[Client, str]:
    client = create_confidential_client(name, ["https://site.example/cb"], actor="test").client
    secret = set_webhook(client, url=url, rotate_secret=False, actor="test")
    assert secret is not None
    client.refresh_from_db()
    return client, secret


def at() -> datetime:
    return datetime(2026, 1, 1, tzinfo=UTC)


def queue_deleted(client: Client, sub: str = "m_01") -> Outbox:
    before = set(Outbox.objects.values_list("pk", flat=True))
    assert enqueue_user_deleted(sub, at(), [client]) == 1
    return Outbox.objects.exclude(pk__in=before).get()


def run() -> worker.Tally:
    return worker.run_once("test")


def test_enqueue_writes_outbox_row_with_event_id_key() -> None:
    client, secret = hooked()
    other, _ = hooked("other", "https://other.example/hook")
    bare = create_confidential_client("bare", ["https://site.example/cb"], actor="t").client

    assert enqueue_user_deleted("m_01", at(), [client, other, bare]) == 2

    rows = list(Outbox.objects.filter(topic=TOPIC).order_by("created_at", "id"))
    assert len(rows) == 2 and not WebhookDelivery.objects.exists()
    by_client = {row.payload["client_pk"]: row for row in rows}
    row = by_client[client.pk]
    event = json.loads(row.payload["body"])
    assert event == {
        "id": row.idempotency_key,
        "type": "user.deleted",
        "sub": "m_01",
        "occurred_at": "2026-01-01T00:00:00Z",
    }
    assert row.payload["event_id"] == event["id"]
    assert row.payload["event_type"] == "user.deleted"
    assert row.tenant is None and row.status == Outbox.Status.PENDING
    assert row.payload["body"] == json.dumps(event, separators=(",", ":"))
    assert set(row.payload) == {"client_pk", "event_id", "event_type", "body"}
    assert secret not in json.dumps(row.payload) and HOOK not in json.dumps(row.payload)
    assert by_client[other.pk].idempotency_key != row.idempotency_key


def test_enqueue_user_merged_writes_one_row_per_client_too() -> None:
    client, _ = hooked()

    assert enqueue_user_merged("m_01", "farrar142", [client]) == 1

    row = Outbox.objects.get(topic=TOPIC)
    assert json.loads(row.payload["body"]) == {
        "id": row.idempotency_key,
        "type": "user.merged",
        "from_sub": "m_01",
        "to_sub": "farrar142",
    }
    assert row.payload["event_type"] == "user.merged"


def test_enqueue_rolls_back_with_the_callers_transaction() -> None:
    client, _ = hooked()

    with pytest.raises(RuntimeError), transaction.atomic():
        enqueue_user_deleted("m_01", at(), [client])
        raise RuntimeError("withdrawal failed")

    assert not Outbox.objects.filter(topic=TOPIC).exists()


def test_event_id_stays_idempotency_key(fake_webhooks: FakeWebhooks) -> None:
    client, _ = hooked()
    row = queue_deleted(client)

    run()

    ((_, body, headers),) = fake_webhooks.sent
    assert json.loads(body)["id"] == row.idempotency_key == headers["X-Sandcorp-Delivery"]
    assert outbox.handler_for(TOPIC).__class__ is AuthWebhookHandler


def test_signature_headers_and_body_unchanged(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, secret = hooked()
    row = queue_deleted(client)
    body = row.payload["body"].encode()

    assert run().done == 1

    ((url, sent, headers),) = fake_webhooks.sent
    assert url == HOOK and sent == body
    timestamp = int(frozen_clock.now().timestamp())
    assert headers == {
        SIGNATURE_HEADER: sign(secret, timestamp, body),
        EVENT_HEADER: "user.deleted",
        "X-Sandcorp-Delivery": row.idempotency_key,
        "User-Agent": "sandcorp-auth-webhook/1",
    }
    assert webhook_secret(client) == secret
    row.refresh_from_db()
    assert row.status == Outbox.Status.DONE and row.finished_at is not None


def test_status_not_2xx_retries_then_dead(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, _ = hooked()
    queue_deleted(client)
    fake_webhooks.answers = [500, 302, 404, *([503] * 5)]

    row = Outbox.objects.get(topic=TOPIC)
    for failures, minutes in enumerate(outbox.RETRY_MINUTES, start=1):
        assert run().retried == 1  # a non-2xx answer is never DONE
        row.refresh_from_db()
        assert row.status == Outbox.Status.PENDING and row.attempts == failures
        assert row.last_error.startswith("status ")
        assert row.due_at == frozen_clock.now() + timedelta(minutes=minutes)
        assert run().rows == []  # not yet
        frozen_clock.advance(minutes * 60)
    assert run().dead == 1

    row.refresh_from_db()
    assert row.status == Outbox.Status.DEAD and row.attempts == outbox.MAX_ATTEMPTS
    assert row.finished_at == frozen_clock.now()
    assert len(fake_webhooks.sent) == outbox.MAX_ATTEMPTS
    assert {body for _, body, _ in fake_webhooks.sent} == {row.payload["body"].encode()}


def test_a_transport_failure_is_retried_and_then_delivered(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, _ = hooked()
    row = queue_deleted(client)
    fake_webhooks.answers = [FetchError("timed out")]

    assert run().retried == 1
    row.refresh_from_db()
    assert row.last_error.startswith("fetch: timed out")

    frozen_clock.advance(60)
    assert run().done == 1
    assert len(fake_webhooks.sent) == 2


def test_private_address_blocked_at_send(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, _ = hooked()
    row = queue_deleted(client)
    fake_webhooks.answers = [WebhookRefused("private_address")]

    tally = run()

    assert tally.dead == 1 and tally.retried == 0  # refused: no retry
    row.refresh_from_db()
    assert row.status == Outbox.Status.DEAD and row.attempts == 1
    assert "private_address" in row.last_error


def test_gate_refuses_a_private_address_for_real(
    frozen_clock: FrozenClock, fake_webhooks: FakeWebhooks
) -> None:
    """The real adapter on the kit's fake network: a name that resolves to a private address
    sends zero bytes and the row is dead at once."""
    from sandcorp_kit.core.outbound.testing import FakeNetwork

    from adapters.webhook_http import KitWebhookHttp, set_webhook_http

    net = FakeNetwork({"hook.example": ["10.0.0.5"]})
    previous = set_webhook_http(KitWebhookHttp(network=net.network))
    try:
        client, _ = hooked()
        row = queue_deleted(client)
        assert run().dead == 1
    finally:
        set_webhook_http(previous)
    row.refresh_from_db()
    assert row.status == Outbox.Status.DEAD
    assert net.calls == []


def test_non_443_port_refused_at_set_webhook_and_at_send() -> None:
    client = create_confidential_client("p", ["https://site.example/cb"], actor="t").client

    with pytest.raises(InvalidWebhookUrl):
        set_webhook(client, url="https://hook.example:8443/h", rotate_secret=False, actor="t")
    with pytest.raises(InvalidWebhookUrl):
        set_webhook(client, url="https://user:pw@hook.example/h", rotate_secret=False, actor="t")
    assert set_webhook(client, url="https://hook.example:443/h", rotate_secret=False, actor="t")

    # A URL that got into the table some other way is still refused by the gate at send time.
    from sandcorp_kit.core.outbound.testing import FakeNetwork

    from adapters.webhook_http import KitWebhookHttp, set_webhook_http

    Client.objects.filter(pk=client.pk).update(webhook_url="https://hook.example:8443/h")
    client.refresh_from_db()
    row = queue_deleted(client)
    net = FakeNetwork({"hook.example": ["93.184.215.14"]})
    previous = set_webhook_http(KitWebhookHttp(network=net.network))
    try:
        assert run().dead == 1
    finally:
        set_webhook_http(previous)
    row.refresh_from_db()
    assert row.status == Outbox.Status.DEAD and net.calls == []


def test_no_webhook_configured_retries_then_sends_once_set(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, _ = hooked()
    row = queue_deleted(client)
    set_webhook(client, url="", rotate_secret=False, actor="t")  # removed before it was sent

    assert run().retried == 1
    row.refresh_from_db()
    assert row.last_error == "no webhook configured" and fake_webhooks.sent == []

    set_webhook(client, url=HOOK, rotate_secret=False, actor="t")
    frozen_clock.advance(60)
    assert run().done == 1
    assert len(fake_webhooks.sent) == 1


def test_a_deleted_client_ends_the_row_without_sending(fake_webhooks: FakeWebhooks) -> None:
    client, _ = hooked()
    row = queue_deleted(client)
    client.delete()

    assert run().dead == 1
    row.refresh_from_db()
    assert row.status == Outbox.Status.DEAD and fake_webhooks.sent == []


def test_expired_lease_row_is_resent_not_unknown(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    """A worker that died after sending: the row is picked again and sent again with the same
    event id (the receiver drops repeats by id) — it does not stop as `unknown`."""
    client, _ = hooked()
    row = queue_deleted(client)
    Outbox.objects.filter(pk=row.pk).update(
        status=Outbox.Status.SENDING,
        attempts=1,
        locked_until=frozen_clock.now() + outbox.LEASE,
    )
    assert run().rows == []  # the lease is alive

    frozen_clock.advance(outbox.LEASE.total_seconds() + 1)
    tally = run()

    assert tally.done == 1 and tally.unknown == 0
    ((_, body, headers),) = fake_webhooks.sent
    assert headers["X-Sandcorp-Delivery"] == row.idempotency_key
    assert json.loads(body)["id"] == row.idempotency_key
    assert AuthWebhookHandler().lookup(row) is outbox.Seen.NOT_FOUND


def test_response_lost_after_send_is_retried(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    from sandcorp_kit.core.outbound.testing import FakeNetwork

    from adapters.webhook_http import KitWebhookHttp, set_webhook_http

    net = FakeNetwork({"hook.example": ["93.184.215.14"]})
    net.reply(HOOK, fail="body")  # the answer was lost after the request went out
    previous = set_webhook_http(KitWebhookHttp(network=net.network))
    try:
        client, _ = hooked()
        row = queue_deleted(client)
        assert run().retried == 1
        net.reply(HOOK, status=200)
        frozen_clock.advance(60)
        assert run().done == 1
    finally:
        set_webhook_http(previous)
    row.refresh_from_db()
    assert row.status == Outbox.Status.DONE and len(net.calls) == 2
    assert dict(net.calls[0].headers)["X-Sandcorp-Delivery"] == row.idempotency_key
    assert dict(net.calls[1].headers)["X-Sandcorp-Delivery"] == row.idempotency_key


def test_worker_death_before_finish_is_resent(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, _ = hooked()
    row = queue_deleted(client)

    def die(*args: object, **kwargs: object) -> bool:
        raise SystemExit("worker killed")

    monkeypatch.setattr(worker, "_finish", die)
    with pytest.raises(SystemExit):
        run()
    monkeypatch.undo()
    row.refresh_from_db()
    assert row.status == Outbox.Status.SENDING and len(fake_webhooks.sent) == 1

    frozen_clock.advance(outbox.LEASE.total_seconds() + 1)
    assert run().done == 1
    assert len(fake_webhooks.sent) == 2
    assert fake_webhooks.sent[0][1] == fake_webhooks.sent[1][1]


def test_failed_hook_logs_without_secrets(
    fake_webhooks: FakeWebhooks, caplog: pytest.LogCaptureFixture
) -> None:
    client, secret = hooked()
    row = queue_deleted(client)
    Outbox.objects.filter(pk=row.pk).update(max_attempts=1)
    fake_webhooks.answers = [500]

    with caplog.at_level(logging.WARNING, logger="services.webhook_outbox"):
        assert run().dead == 1

    text = "\n".join(record.getMessage() for record in caplog.records)
    assert row.idempotency_key in text and str(client.pk) in text and "status 500" in text
    assert secret not in text and HOOK not in text and row.payload["body"] not in text


def test_legacy_rows_still_delivered_after_cutover(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, _ = hooked()
    legacy = WebhookDelivery.objects.create(
        event_id="01LEGACY0000000000000000AA",
        client=client,
        event_type="user.deleted",
        body='{"id":"01LEGACY0000000000000000AA","type":"user.deleted","sub":"m_x"}',
        created_at=frozen_clock.now(),
        next_attempt_at=frozen_clock.now(),
    )

    out = io.StringIO()
    call_command("webhooks", "deliver", stdout=out)

    legacy.refresh_from_db()
    assert legacy.delivered_at == frozen_clock.now()
    ((url, body, headers),) = fake_webhooks.sent
    assert url == HOOK and headers["X-Sandcorp-Delivery"] == legacy.event_id
    assert "delivered=1" in out.getvalue()


def test_deliver_command_runs_both_stores(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, _ = hooked()
    WebhookDelivery.objects.create(
        event_id="01LEGACY0000000000000000AB",
        client=client,
        event_type="user.deleted",
        body="{}",
        created_at=frozen_clock.now(),
        next_attempt_at=frozen_clock.now(),
    )
    row = queue_deleted(client)

    out = io.StringIO()
    call_command("webhooks", "deliver", stdout=out)

    assert len(fake_webhooks.sent) == 2
    assert out.getvalue().strip() == (
        "delivered=1 retrying=0 gave_up=0 outbox_done=1 outbox_retried=0 outbox_dead=0 "
        "outbox_unknown=0"
    )
    row.refresh_from_db()
    assert row.status == Outbox.Status.DONE


def test_list_command_shows_both_stores(frozen_clock: FrozenClock) -> None:
    client, _ = hooked()
    WebhookDelivery.objects.create(
        event_id="01LEGACY0000000000000000AC",
        client=client,
        event_type="user.deleted",
        body="{}",
        created_at=frozen_clock.now(),
        next_attempt_at=frozen_clock.now(),
    )
    pending = queue_deleted(client)
    done = queue_deleted(client, "m_02")
    Outbox.objects.filter(pk=done.pk).update(status=Outbox.Status.DONE)
    dead = queue_deleted(client, "m_03")
    Outbox.objects.filter(pk=dead.pk).update(status=Outbox.Status.DEAD, last_error="status 500")

    out = io.StringIO()
    call_command("webhooks", "list", stdout=out)

    lines = [line.split("\t") for line in out.getvalue().splitlines()]
    assert {(line[0], line[1]) for line in lines} == {
        ("legacy", "01LEGACY0000000000000000AC"),
        ("outbox", pending.idempotency_key),
        ("outbox", dead.idempotency_key),
    }
    (dead_line,) = [line for line in lines if line[1] == dead.idempotency_key]
    assert dead_line[5] == f"dead id={dead.pk}" and dead_line[6] == "status 500"


# --- rollback-export ---------------------------------------------------------------------------


def make_rows(client: Client) -> dict[str, Outbox]:
    rows = {name: queue_deleted(client, f"m_{name}") for name in "abcdef"}
    for name, status in {
        "b": Outbox.Status.SENDING,
        "c": Outbox.Status.UNKNOWN,
        "d": Outbox.Status.DEAD,
        "e": Outbox.Status.DONE,
    }.items():
        Outbox.objects.filter(pk=rows[name].pk).update(
            status=status, attempts=2, last_error="x" if name != "e" else ""
        )
    Outbox.objects.filter(pk=rows["f"].pk).update(topic="other.topic")
    return rows


def test_rollback_export_moves_open_rows_only() -> None:
    client, _ = hooked()
    rows = make_rows(client)

    moved = rollback_export(include_dead=False, dry_run=False)

    assert moved == 3  # pending a, sending b, unknown c
    copies = {d.event_id: d for d in WebhookDelivery.objects.all()}
    assert set(copies) == {rows[n].idempotency_key for n in "abc"}
    copy = copies[rows["b"].idempotency_key]
    assert copy.client == client and copy.event_type == "user.deleted"
    assert copy.body == rows["b"].payload["body"] and copy.attempts == 2
    assert copy.next_attempt_at == rows["b"].due_at and copy.delivered_at is None
    remaining = set(Outbox.objects.filter(topic=TOPIC).values_list("idempotency_key", flat=True))
    assert remaining == {rows["d"].idempotency_key, rows["e"].idempotency_key}  # dead, done stay
    assert Outbox.objects.filter(topic="other.topic").exists()

    assert rollback_export(include_dead=True, dry_run=False) == 1
    assert WebhookDelivery.objects.filter(event_id=rows["d"].idempotency_key).exists()
    assert not Outbox.objects.filter(pk=rows["d"].pk).exists()
    assert Outbox.objects.filter(pk=rows["e"].pk).exists()  # done is never exported


def test_rollback_export_takes_rows_the_old_image_ended_for_lack_of_a_handler() -> None:
    """Rolling back to an image from before the handler: its worker ends every `auth.webhook`
    row as dead with "처리기 없음". Those were never sent, so they come back like open rows; a
    row that really failed to send stays dead unless `--include-dead` asks for it."""
    client, _ = hooked()
    never_sent = queue_deleted(client, "m_never")
    failed = queue_deleted(client, "m_failed")
    Outbox.objects.filter(pk=never_sent.pk).update(
        status=Outbox.Status.DEAD, last_error=f"처리기 없음: {TOPIC}", attempts=1
    )
    Outbox.objects.filter(pk=failed.pk).update(
        status=Outbox.Status.DEAD, last_error="status 500", attempts=8
    )

    assert rollback_export(include_dead=False, dry_run=True) == 1
    assert rollback_export(include_dead=False, dry_run=False) == 1

    assert WebhookDelivery.objects.get().event_id == never_sent.idempotency_key
    assert list(Outbox.objects.filter(topic=TOPIC)) == [Outbox.objects.get(pk=failed.pk)]


def test_rollback_export_dry_run_changes_nothing() -> None:
    client, _ = hooked()
    make_rows(client)

    assert rollback_export(include_dead=True, dry_run=True) == 4
    assert not WebhookDelivery.objects.exists()
    assert Outbox.objects.filter(topic=TOPIC).count() == 5


def test_rollback_export_is_idempotent() -> None:
    client, _ = hooked()
    rows = make_rows(client)
    # a copy already in the old table (moved before): not copied again, and not duplicated
    WebhookDelivery.objects.create(
        event_id=rows["a"].idempotency_key,
        client=client,
        event_type="user.deleted",
        body=rows["a"].payload["body"],
        created_at=at(),
        next_attempt_at=at(),
    )

    assert rollback_export(include_dead=False, dry_run=False) == 2
    assert rollback_export(include_dead=False, dry_run=False) == 0
    assert WebhookDelivery.objects.count() == 3


def test_rollback_export_command() -> None:
    client, _ = hooked()
    make_rows(client)

    out = io.StringIO()
    call_command("webhooks", "rollback-export", "--dry-run", stdout=out)
    assert "3" in out.getvalue() and not WebhookDelivery.objects.exists()
    out = io.StringIO()
    call_command("webhooks", "rollback-export", "--include-dead", stdout=out)
    assert "4" in out.getvalue() and WebhookDelivery.objects.count() == 4


def test_rollback_then_old_sender_delivers_once(
    fake_webhooks: FakeWebhooks, frozen_clock: FrozenClock
) -> None:
    client, _ = hooked()
    open_row = queue_deleted(client, "m_open")
    done_row = queue_deleted(client, "m_done")
    Outbox.objects.filter(pk=done_row.pk).update(status=Outbox.Status.DONE)

    rollback_export(include_dead=False, dry_run=False)
    report = deliver_due()  # the old code's sender

    assert report.delivered == 1
    ((_, body, headers),) = fake_webhooks.sent
    assert headers["X-Sandcorp-Delivery"] == open_row.idempotency_key
    assert json.loads(body)["sub"] == "m_open"
    assert deliver_due().delivered == 0
    assert run().rows == []  # nothing left in the Outbox for the new sender
    assert len(fake_webhooks.sent) == 1
