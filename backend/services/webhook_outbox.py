"""The `auth.webhook` Outbox topic (#169): sends the rows `services.webhooks._enqueue` wrote.

The kit worker picks a due row and calls `AuthWebhookHandler.send`; how `send` ends decides the
row (the kit does not look at a return value, so a failure is always an exception):

- 2xx: returns, the row is done.
- any other status (a 3xx is not followed), no answer, or no webhook set (yet): `Transient`, the
  kit retries it after 1, 5, 15, 60, 180, 360, 720 minutes and the row is dead after the 8th
  attempt.
- a URL the outbound gate refuses (not https, port other than 443, a non-public address):
  `Rejected`, dead at once — nothing was sent and the same URL is refused again.

The URL and the signing secret are read from the `Client` at send time, never copied into the
row (`payload` = `client_pk`, `event_id`, `event_type`, `body`).
"""

import logging
from typing import Final

from django.db import transaction
from django.db.models import Q
from sandcorp_kit.core.errors import Rejected, Transient
from sandcorp_kit.core.models import Outbox
from sandcorp_kit.core.outbox import Seen

from adapters.http import FetchError
from adapters.webhook_http import WebhookRefused, get_webhook_http
from oauth.models import Client, WebhookDelivery
from services.webhooks import OUTBOX_TOPIC, request_headers, webhook_secret

logger = logging.getLogger(__name__)

# Rows `webhooks rollback-export` moves back to the old table: still to be sent (or unsure).
_OPEN: Final = (Outbox.Status.PENDING, Outbox.Status.SENDING, Outbox.Status.UNKNOWN)
# What the kit's worker writes when a row's topic has no handler (an image from before this
# handler, after a rollback): the row was never sent, so it is as open as a pending one.
_NO_HANDLER: Final = "처리기 없음"


class AuthWebhookHandler:
    def send(self, row: Outbox) -> None:
        payload = row.payload
        client = Client.objects.filter(pk=payload["client_pk"]).first()
        if client is None:
            raise Rejected("client no longer exists")
        secret = webhook_secret(client)
        if secret is None:
            # Like the old queue: it may be set again before the last attempt.
            raise Transient("no webhook configured")
        body = str(payload["body"]).encode()
        headers = request_headers(
            secret, str(payload["event_type"]), str(payload["event_id"]), body
        )
        try:
            status = get_webhook_http().post(client.webhook_url, body, headers=headers)
        except WebhookRefused as error:
            raise Rejected(str(error)) from error
        except FetchError as error:
            raise Transient(f"fetch: {error}"[:200]) from error
        if not 200 <= status < 300:
            raise Transient(f"status {status}")

    def lookup(self, row: Outbox) -> Seen:
        """A row whose lease ran out (the worker died mid-send) is sent again: the receiver drops
        a repeated `event_id` (`docs/resource-server-token-validation.md` section 11)."""
        return Seen.NOT_FOUND

    def failed(self, row: Outbox, error: str) -> None:
        """Dead or unknown: there is no business state to fix, so only a log line (no secret,
        no URL, no body)."""
        logger.warning(
            "webhook %s for client %s ended %s: %s",
            row.payload.get("event_id"),
            row.payload.get("client_pk"),
            row.status,
            error[:200],
        )


def rollback_export(*, include_dead: bool, dry_run: bool) -> int:
    """Move the open Outbox rows back into the old `WebhookDelivery` table (for rolling the code
    back to the old sender) and delete the moved rows, so the two stores never send twice.
    Open means pending, sending, unknown, and dead only because the worker of the old image had
    no handler for the topic (never sent). A row that really failed to send moves only with
    `include_dead`. `done` rows are not moved. A row whose `event_id` is already in the old
    table is left alone.
    Returns how many rows were (or, with `dry_run`, would be) moved. One transaction."""
    wanted = Q(status__in=_OPEN) | Q(status=Outbox.Status.DEAD, last_error__startswith=_NO_HANDLER)
    if include_dead:
        wanted |= Q(status=Outbox.Status.DEAD)
    moved = 0
    with transaction.atomic():
        rows = (
            Outbox.objects.select_for_update()
            .filter(wanted, topic=OUTBOX_TOPIC)
            .order_by("created_at", "id")
        )
        for row in rows:
            event_id = str(row.payload["event_id"])
            client = Client.objects.filter(pk=row.payload["client_pk"]).first()
            if client is None or WebhookDelivery.objects.filter(event_id=event_id).exists():
                continue
            moved += 1
            if dry_run:
                continue
            WebhookDelivery.objects.create(
                event_id=event_id,
                client=client,
                event_type=str(row.payload["event_type"]),
                body=str(row.payload["body"]),
                created_at=row.created_at,
                attempts=row.attempts,
                next_attempt_at=row.due_at,
                last_error=row.last_error[:200],
            )
            row.delete()
    return moved
