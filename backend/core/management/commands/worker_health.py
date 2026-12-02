"""`manage.py worker_health` — the worker container's health check (#170).

`kit_worker` opens no port, so its health is its heartbeat: exit 0 when the newest
`WorkerHeartbeat` is at most 90 seconds old (the window `/readyz` uses), else exit 1.
"""

from django.core.management.base import BaseCommand, CommandError
from django.db.models import Max
from sandcorp_kit.core.clock import now
from sandcorp_kit.core.models import WorkerHeartbeat
from sandcorp_kit.core.views import HEARTBEAT_WITHIN


class Command(BaseCommand):
    help = "키트 워커 박동이 90초 안이면 종료 코드 0, 아니면 1(워커 컨테이너 healthcheck)"

    def handle(self, *args: object, **options: object) -> None:
        last = WorkerHeartbeat.objects.aggregate(last=Max("at"))["last"]
        if last is None:
            raise CommandError("워커 박동이 한 번도 없다", returncode=1)
        age = now() - last
        if age > HEARTBEAT_WITHIN:
            raise CommandError(f"마지막 박동이 {int(age.total_seconds())}초 전이다", returncode=1)
        self.stdout.write(f"ok {int(age.total_seconds())}s")
