from argparse import ArgumentParser

from django.core.management.base import BaseCommand, CommandError

from oauth.models import Client, WebhookDelivery
from services.webhooks import blocked_reason, deliver_due


class Command(BaseCommand):
    help = (
        "웹훅 대기열(ADR 0004): deliver — 보낼 때가 된 전송을 보낸다(5분마다 돌린다). "
        "list — 끝나지 않은 전송과 포기한 전송. "
        "check-urls — 웹훅 URL이 키트 외부 호출 관문(https·443·공인 주소)을 지나는지 점검."
    )

    def add_arguments(self, parser: ArgumentParser) -> None:
        actions = parser.add_subparsers(dest="action", required=True)
        deliver = actions.add_parser("deliver", help="보낼 때가 된 전송을 보낸다")
        deliver.add_argument("--limit", type=int, default=100)
        actions.add_parser("list", help="대기 중이거나 포기한 전송 목록")
        actions.add_parser(
            "check-urls", help="웹훅 URL마다 OK 또는 BLOCKED(이유) — 막히는 것이 있으면 종료 코드 1"
        )

    def handle(self, *args: object, **options: object) -> None:
        if options["action"] == "deliver":
            limit = options["limit"]
            assert isinstance(limit, int)
            report = deliver_due(limit=limit)
            self.stdout.write(
                f"delivered={report.delivered} retrying={report.retrying} gave_up={report.gave_up}"
            )
            return
        if options["action"] == "check-urls":
            blocked = 0
            for client in Client.objects.exclude(webhook_url="").order_by("pk"):
                reason = blocked_reason(client.webhook_url)
                blocked += reason is not None
                verdict = "OK" if reason is None else f"BLOCKED({reason})"
                self.stdout.write(f"{client.client_id}\t{verdict}")
            if blocked:
                raise CommandError(f"{blocked} webhook URL(s) would be blocked", returncode=1)
            return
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
                f"{delivery.event_id}\t{delivery.event_type}\t{delivery.client.client_id}\t"
                f"attempts={delivery.attempts}\t{state}\t{delivery.last_error}"
            )
