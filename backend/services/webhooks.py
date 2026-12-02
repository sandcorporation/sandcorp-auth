"""Outgoing webhooks (#39, ADR 0004): `user.deleted`, sent to the clients a withdrawn member had
consented to, and `user.merged` (#100), sent to the clients a member merged into the owner had
consented to (the member's data moves to `to_sub`; nothing is to be deleted).

- A client has a webhook URL and a secret (`set_webhook`). The secret is shown once and stored
  encrypted with SIGNING_KEY_ENCRYPTION_KEY: HMAC needs the secret itself.
- Withdrawal does not call anyone: `enqueue_user_deleted` writes one sandcorp-kit Outbox row
  (topic `auth.webhook`, #169) per client in the withdrawal's transaction, and the kit worker
  (`kit_worker`, or `manage.py webhooks deliver` from cron until the worker runs) sends the rows
  that are due through `services.webhook_outbox.AuthWebhookHandler`. The kit's retry table
  (1, 5, 15, 60, 180, 360, 720 minutes, dead after the 8th attempt) applies.
- Every attempt sends the same body, signed at send time:
  `X-Sandcorp-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`.
  A 2xx answer ends it; anything else is retried; a URL the outbound gate refuses ends it at once.
- `WebhookDelivery` is the old queue. No new row is written; `deliver_due` only drains the rows
  that were queued before the cut-over (and `webhooks rollback-export` moves open Outbox rows
  back into it when the code is rolled back).
"""

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from django.core.exceptions import ValidationError
from django.core.validators import URLValidator
from django.db import transaction
from django.db.models import F
from sandcorp_kit.core import outbox
from sandcorp_kit.core.outbound import OutboundFailed, OutboundRefused, check, parse

from adapters.clock import get_clock
from adapters.http import FetchError, get_http_client
from adapters.randomness import get_randomness
from adapters.webhook_http import get_webhook_http
from oauth.models import Client, WebhookDelivery
from services import audit
from services.crypto import open_secret, seal
from services.members import new_ulid

USER_DELETED: Final = "user.deleted"
USER_MERGED: Final = "user.merged"
SIGNATURE_HEADER: Final = "X-Sandcorp-Signature"
EVENT_HEADER: Final = "X-Sandcorp-Event"
DELIVERY_HEADER: Final = "X-Sandcorp-Delivery"
# The old queue's table (`WebhookDelivery`, drained by `deliver_due`): wait after the 1st, 2nd,
# ... failed attempt; after the last one there is no next attempt. New events use the kit's table.
RETRY_DELAYS: Final = (
    timedelta(minutes=5),
    timedelta(minutes=15),
    timedelta(hours=1),
    timedelta(hours=3),
    timedelta(hours=6),
    timedelta(hours=12),
    timedelta(hours=24),
)
MAX_ATTEMPTS: Final = len(RETRY_DELAYS) + 1
# A claimed row is not picked again for this long (a sender that died mid-attempt).
CLAIM_LEASE: Final = timedelta(minutes=10)
SECRET_BYTES: Final = 32
OUTBOX_TOPIC: Final = "auth.webhook"


class InvalidWebhookUrl(Exception):
    pass


def validate_webhook_url(url: str) -> str:
    """The URL a client may be given as its webhook, stripped; "" (no webhook) is fine. Raises
    InvalidWebhookUrl: not https, over 500 characters, a port other than 443 or anything else the
    kit's outbound gate would refuse at send time (user info in the URL, ...). One rule for
    `set_webhook` (command, admin save) and the admin form."""
    url = url.strip()
    if not url:
        return ""
    try:
        URLValidator(schemes=["https"])(url)
    except ValidationError as error:
        raise InvalidWebhookUrl(url) from error
    if len(url) > 500:
        raise InvalidWebhookUrl(url)
    try:  # the same rule the gate applies at send time, caught here first
        if parse(url).port != 443:
            raise InvalidWebhookUrl(url)
    except OutboundRefused as error:
        raise InvalidWebhookUrl(url) from error
    return url


def set_webhook(
    client: Client, *, url: str | None, rotate_secret: bool, actor: str, ip: str = ""
) -> str | None:
    """Set the client's webhook URL (None keeps it, "" removes it and its secret) and, with
    `rotate_secret` (or when a URL is set and there is no secret yet), make a new secret.
    Returns the new secret (shown once) or None. Raises InvalidWebhookUrl (not https, a port
    other than 443, or anything else the kit's outbound gate would refuse)."""
    fields: list[str] = []
    if url is not None:
        url = validate_webhook_url(url)
        client.webhook_url = url
        fields.append("webhook_url")
        if not url:
            client.webhook_secret_encrypted = None
            client.webhook_secret_sealed = None  # type: ignore[assignment]
            fields += ["webhook_secret_encrypted", "webhook_secret_sealed"]
    secret: str | None = None
    needs_secret = bool(client.webhook_url) and client.webhook_secret_encrypted is None
    if client.webhook_url and (rotate_secret or needs_secret):
        secret = get_randomness().token_bytes(SECRET_BYTES).hex()
        sealed = seal(secret.encode())
        client.webhook_secret_encrypted = sealed.legacy
        client.webhook_secret_sealed = sealed.sealed
        fields += ["webhook_secret_encrypted", "webhook_secret_sealed"]
    if fields:
        client.save(update_fields=sorted(set(fields)))
        audit.record(
            audit.CLIENT_WEBHOOK_CHANGED,
            actor=actor,
            client_id=client.client_id,
            ip=ip,
            detail={"url": client.webhook_url, "new_signing_key": secret is not None},
        )
    return secret


def blocked_reason(url: str) -> str | None:
    """Why the kit's outbound gate would not send to `url`, or None when it would: https on port
    443, a clean host name, every address the name resolves to public. `webhooks check-urls`
    runs this over every configured client before webhooks move to the gate."""
    try:
        parsed = parse(url)
        if parsed.scheme != "https":
            return "scheme"
        if parsed.port != 443:
            return "port"
        if parsed.literal is not None:
            answer = [str(parsed.literal)]
        else:
            answer = get_http_client().resolve(parsed.host)
        check(answer)
    except OutboundRefused as refused:
        return refused.reason
    except OutboundFailed:  # an empty answer
        return "dns"
    except FetchError:  # the name does not resolve
        return "dns"
    return None


def webhook_secret(client: Client) -> str | None:
    raw = client.webhook_secret_encrypted
    if not client.webhook_url or raw is None:
        return None
    return open_secret(client.webhook_secret_sealed, raw).decode()


def sign(secret: str, timestamp: int, body: bytes) -> str:
    """The `X-Sandcorp-Signature` value for `body` sent at `timestamp` (unix seconds)."""
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256)
    return f"t={timestamp},v1={mac.hexdigest()}"


def request_headers(secret: str, event_type: str, event_id: str, body: bytes) -> dict[str, str]:
    """The headers of one attempt, signed now: both senders (the Outbox handler and the old
    table's) send exactly these."""
    timestamp = int(get_clock().now().timestamp())
    return {
        SIGNATURE_HEADER: sign(secret, timestamp, body),
        EVENT_HEADER: event_type,
        DELIVERY_HEADER: event_id,
        "User-Agent": "sandcorp-auth-webhook/1",
    }


def enqueue_user_deleted(sub: str, occurred_at: datetime, clients: list[Client]) -> int:
    """Queue `user.deleted` for `sub` to each client that has a webhook. Call it inside the
    withdrawal's transaction (the Outbox rows roll back with it). Returns how many were queued."""
    when = occurred_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _enqueue(USER_DELETED, {"sub": sub, "occurred_at": when}, clients)


def enqueue_user_merged(from_sub: str, to_sub: str, clients: list[Client]) -> int:
    """Queue `user.merged` (`{"id", "type", "from_sub", "to_sub"}`, #100) to each client that
    has a webhook. Call it inside the merge's transaction. Returns how many were queued."""
    return _enqueue(USER_MERGED, {"from_sub": from_sub, "to_sub": to_sub}, clients)


def _enqueue(event_type: str, fields: dict[str, str], clients: list[Client]) -> int:
    """One Outbox row per client that has a webhook, written in the caller's transaction (it
    rolls back with it). The secret and the URL are not copied: the handler reads them from the
    client when it sends. `tenant=None`: the auth server has no tenant context."""
    queued = 0
    for client in clients:
        if not client.webhook_url or client.webhook_secret_encrypted is None:
            continue
        event_id = new_ulid()
        body = json.dumps({"id": event_id, "type": event_type, **fields}, separators=(",", ":"))
        outbox.enqueue(
            OUTBOX_TOPIC,
            {
                "client_pk": client.pk,
                "event_id": event_id,
                "event_type": event_type,
                "body": body,
            },
            idempotency_key=event_id,
            tenant=None,
        )
        queued += 1
    return queued


@dataclass
class DeliveryReport:
    delivered: int = 0
    retrying: int = 0
    gave_up: int = 0


def deliver_due(*, limit: int = 100) -> DeliveryReport:
    """Send every queued delivery whose time has come (at most `limit`)."""
    report = DeliveryReport()
    now = get_clock().now()
    due = list(
        WebhookDelivery.objects.filter(
            delivered_at__isnull=True, gave_up_at__isnull=True, next_attempt_at__lte=now
        )
        .order_by("next_attempt_at", "pk")
        .values_list("pk", "next_attempt_at")[:limit]
    )
    for pk, next_attempt_at in due:
        # Claim it (another sender running at the same time skips it), then send unlocked.
        claimed = WebhookDelivery.objects.filter(
            pk=pk,
            next_attempt_at=next_attempt_at,
            delivered_at__isnull=True,
            gave_up_at__isnull=True,
        ).update(next_attempt_at=now + CLAIM_LEASE, attempts=F("attempts") + 1, last_attempt_at=now)
        if not claimed:
            continue
        delivery = WebhookDelivery.objects.select_related("client").get(pk=pk)
        error = _send(delivery)
        with transaction.atomic():
            if error is None:
                delivery.delivered_at = now
                delivery.next_attempt_at = None
                delivery.last_error = ""
                report.delivered += 1
            elif delivery.attempts >= MAX_ATTEMPTS:
                delivery.gave_up_at = now
                delivery.next_attempt_at = None
                delivery.last_error = error
                report.gave_up += 1
            else:
                delivery.next_attempt_at = now + RETRY_DELAYS[delivery.attempts - 1]
                delivery.last_error = error
                report.retrying += 1
            delivery.save(
                update_fields=["delivered_at", "gave_up_at", "next_attempt_at", "last_error"]
            )
    return report


def _send(delivery: WebhookDelivery) -> str | None:
    """One attempt; None when the client answered 2xx, else why not."""
    secret = webhook_secret(delivery.client)
    if secret is None:
        return "no webhook configured"
    body = delivery.body.encode()
    headers = request_headers(secret, delivery.event_type, delivery.event_id, body)
    try:
        status = get_webhook_http().post(delivery.client.webhook_url, body, headers=headers)
    except FetchError as error:
        return f"fetch: {error}"[:200]
    if 200 <= status < 300:
        return None
    return f"status {status}"
