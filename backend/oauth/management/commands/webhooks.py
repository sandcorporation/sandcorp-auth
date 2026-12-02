from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError
from sandcorp_kit.core import worker
from sandcorp_kit.core.models import Outbox

from oauth.models import Client, WebhookDelivery
from services.webhook_outbox import rollback_export
from services.webhooks import OUTBOX_TOPIC, blocked_reason, deliver_due


class Command(BaseCommand):
    help = (
        "웹훅 전송(ADR 0004, #169): deliver — 옛 표의 보낼 때가 된 전송을 보내고 키트 워커 한 바퀴"
        "(Outbox)를 돈다(워커가 없는 동안 5분마다 돌린다). "
        "list — 끝나지 않은 전송과 포기한 전송(옛 표 legacy·키트 Outbox). "
        "check-urls — 웹훅 URL이 키트 외부 호출 관문(https·443·공인 주소)을 지나는지 점검. "
        "rollback-export — 코드를 되돌릴 때 Outbox의 열린 행을 옛 표로 옮긴다."
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True)
        deliver = actions.add_parser(
            "deliver", help="옛 표의 보낼 때가 된 전송을 보내고 워커 한 바퀴를 돈다"
        )
        deliver.add_argument("--limit", type=int, default=100, help="옛 표에서 한 번에 보낼 수")
        actions.add_parser("list", help="대기 중이거나 포기한 전송 목록(옛 표·Outbox)")
        actions.add_parser(
            "check-urls", help="웹훅 URL마다 OK 또는 BLOCKED(이유) — 막히는 것이 있으면 종료 코드 1"
        )
        export = actions.add_parser(
            "rollback-export", help="Outbox의 대기·전송 중·unknown 행을 옛 표로 옮기고 지운다"
        )
        export.add_argument("--include-dead", action="store_true", help="dead 행도 옮긴다")
        export.add_argument("--dry-run", action="store_true", help="옮기지 않고 개수만 센다")

    def handle(self, *args: object, **options: object) -> None:
        action = options["action"]
        if action == "deliver":
            limit = options["limit"]
            assert isinstance(limit, int)
            report = deliver_due(limit=limit)
            # The same round `kit_worker --once` runs (without its heartbeat: only a running
            # worker may tell `/readyz` that there is one).
            tally = worker.run_once(worker.default_worker_id())
            self.stdout.write(
                f"delivered={report.delivered} retrying={report.retrying} gave_up={report.gave_up} "
                f"outbox_done={tally.done} outbox_retried={tally.retried} "
                f"outbox_dead={tally.dead} outbox_unknown={tally.unknown}"
            )
            return
        if action == "check-urls":
            blocked = 0
            for client in Client.objects.exclude(webhook_url="").order_by("pk"):
                reason = blocked_reason(client.webhook_url)
                blocked += reason is not None
                verdict = "OK" if reason is None else f"BLOCKED({reason})"
                self.stdout.write(f"{client.client_id}\t{verdict}")
            if blocked:
                raise CommandError(f"{blocked} webhook URL(s) would be blocked", returncode=1)
            return
        if action == "rollback-export":
            dry_run = bool(options["dry_run"])
            moved = rollback_export(include_dead=bool(options["include_dead"]), dry_run=dry_run)
            verb = "옮길 행" if dry_run else "옛 표로 옮긴 행"
            self.stdout.write(f"{verb} {moved}건")
            return
        self._list()

    def _list(self) -> None:
        """`legacy|outbox<TAB>event_id<TAB>event_type<TAB>client<TAB>attempts<TAB>state<TAB>error`."""
        for delivery in (
            WebhookDelivery.objects.filter(delivered_at__isnull=True)
            .select_related("client")
            .order_by("created_at", "pk")
        ):
            state = (
                "gave_up"
                if delivery.gave_up_at
                else f"next={delivery.next_attempt_at:%Y-%m-%dT%H:%M:%SZ}"
            )
            self.stdout.write(
                f"legacy\t{delivery.event_id}\t{delivery.event_type}\t{delivery.client.client_id}\t"
                f"attempts={delivery.attempts}\t{state}\t{delivery.last_error}"
            )
        clients = dict(Client.objects.values_list("pk", "client_id"))
        shown = [
            Outbox.Status.PENDING,
            Outbox.Status.SENDING,
            Outbox.Status.DEAD,
            Outbox.Status.UNKNOWN,
        ]
        for row in Outbox.objects.filter(topic=OUTBOX_TOPIC, status__in=shown).order_by(
            "created_at", "id"
        ):
            state = (
                row.status
                if row.status != Outbox.Status.PENDING
                else f"pending next={row.due_at:%Y-%m-%dT%H:%M:%SZ}"
            )
            state += f" id={row.pk}"  # for `kit_outbox requeue <id>`
            client_id = clients.get(row.payload.get("client_pk"), "?")
            self.stdout.write(
                f"outbox\t{row.idempotency_key}\t{row.payload.get('event_type')}\t{client_id}\t"
                f"attempts={row.attempts}\t{state}\t{row.last_error}"
            )
