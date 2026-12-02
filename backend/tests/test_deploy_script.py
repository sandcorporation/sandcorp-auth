"""Moving to production with the kit worker (#170): the deploy script replaces the worker after
the migration and checks `/readyz`, the worker container's health check is `worker_health`, and
the kit's `/readyz` is routed next to the unchanged `/api/health`."""

import io
import re
import socket
from datetime import timedelta
from pathlib import Path

import pytest
from django.core.management import CommandError, call_command
from django.test import Client
from sandcorp_kit.core.models import WorkerHeartbeat

from tests.conftest import FrozenClock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy" / "deploy.sh"
# What `kit_worker` calls itself in this container: `<host name>:<pid>`.
WORKER = f"{socket.gethostname()}:1"


def position(text: str, pattern: str) -> int:
    found = re.search(pattern, text)
    assert found is not None, pattern
    return found.start()


def test_worker_replaced_after_migrate_and_checked() -> None:
    text = SCRIPT.read_text()

    migrate = position(text, r"python manage\.py migrate --noinput")
    web = position(text, r"up -d \$BUILD_FLAG --no-deps --force-recreate web")
    web_healthy = position(text, r"wait_healthy web")
    worker = position(text, r"up -d \$BUILD_FLAG --no-deps --force-recreate worker")
    worker_healthy = position(text, r"wait_healthy worker")
    readyz = position(text, r"127\.0\.0\.1:8000/readyz")
    assert migrate < web < web_healthy < worker < worker_healthy < readyz
    # The worker is replaced only when the compose file has one (an old checkout has none).
    guard = position(text, r"config --services \| grep -qx worker")
    assert web_healthy < guard < worker
    # Nothing stops the old worker before the migration: it is replaced like web, after it.
    for stopping in re.finditer(r"\b(stop|down|kill|rm)\b[^\n]*worker", text):
        assert stopping.start() > worker  # only the rollback branch, after the replace branch
    assert subprocess_bash_n(SCRIPT) == 0


def subprocess_bash_n(path: Path) -> int:
    import subprocess

    return subprocess.run(["bash", "-n", str(path)], check=False).returncode  # noqa: S603, S607


def test_worker_service_runs_the_same_image_with_a_heartbeat_health_check() -> None:
    text = (ROOT / "docker-compose.prod.yml").read_text()
    web, worker = text.split("\n  web:\n")[1].split("\n  worker:\n")

    assert "image: ${AUTH_IMAGE:-sandcorp-auth-web:latest}" in web
    assert "image: ${AUTH_IMAGE:-sandcorp-auth-web:latest}" in worker  # the same image
    assert "env_file: [.env]" in worker
    assert 'command: ["python", "manage.py", "kit_worker"]' in worker
    assert "ports:" not in worker and "restart: unless-stopped" in worker
    assert '["CMD", "python", "manage.py", "worker_health"]' in worker
    assert 'DJANGO_DEBUG: "0"' in worker


@pytest.mark.django_db
def test_worker_health_command(frozen_clock: FrozenClock) -> None:
    def health() -> int:
        try:
            call_command("worker_health", stdout=io.StringIO())
        except CommandError as error:
            return error.returncode
        return 0

    assert health() == 1  # no worker has ever beaten

    WorkerHeartbeat.objects.create(worker_id=WORKER, at=frozen_clock.now() - timedelta(seconds=91))
    assert health() == 1
    WorkerHeartbeat.objects.filter(worker_id=WORKER).update(
        at=frozen_clock.now() - timedelta(seconds=90)
    )
    assert health() == 0
    WorkerHeartbeat.objects.filter(worker_id=WORKER).update(at=frozen_clock.now())
    assert health() == 0
    frozen_clock.advance(91)
    assert health() == 1  # the worker stopped beating


@pytest.mark.django_db
def test_worker_health_only_counts_this_containers_heartbeat(frozen_clock: FrozenClock) -> None:
    """After `--force-recreate` the old container's last beat is still fresh: it must not make
    the new container healthy before the new worker beats itself (the container id is the host
    name, so each replacement is told apart)."""

    def health() -> int:
        try:
            call_command("worker_health", stdout=io.StringIO())
        except CommandError as error:
            return error.returncode
        return 0

    WorkerHeartbeat.objects.create(worker_id="0123456789ab:1", at=frozen_clock.now())
    assert health() == 1

    WorkerHeartbeat.objects.create(worker_id=f"{socket.gethostname()}:1", at=frozen_clock.now())
    assert health() == 0


def test_old_image_without_a_worker_stops_the_worker_instead_of_waiting_for_it() -> None:
    """A rollback deploys an image from before the worker (no `worker_health` command): the
    script must not start the old image as a worker (it has no `auth.webhook` handler and would
    end the pending rows as dead) nor wait for a health check that cannot pass."""
    text = SCRIPT.read_text()

    probe = position(text, r"grep -qx worker_health")
    replace = position(text, r"up -d \$BUILD_FLAG --no-deps --force-recreate worker")
    stop = position(text, r"stop worker")
    assert position(text, r"config --services \| grep -qx worker") < probe < replace < stop
    assert "rollback-export" in text  # the message that points at the next step


def test_worker_support_is_told_by_the_command_list_and_a_failed_probe_fails_the_deploy() -> None:
    """The exit code of `worker_health --help` also fails for an exec error or an OOM kill, which
    would read as "an image without a worker" and take a healthy worker down. The script lists the
    commands, looks for the name, and stops when the listing itself fails."""
    text = SCRIPT.read_text()

    assert "worker_health --help" not in text
    listing = position(
        text, r"commands=\$\(compose exec -T web python manage\.py help --commands\) \|\| \{"
    )
    failing = text.index("exit 1", listing)
    decision = position(text, r'if grep -qx worker_health <<<"\$commands"; then')
    assert listing < failing < decision  # the listing's failure ends the script before the decision
    # Not `... | grep -q`: under pipefail grep's early exit would be a SIGPIPE failure.
    assert not re.search(r"\|\s*grep -qx worker_health", text)


def test_readyz_failure_prints_the_checks() -> None:
    assert "HTTPError" in SCRIPT.read_text() and "e.read()" in SCRIPT.read_text()


@pytest.mark.django_db
def test_readyz_routed(client: Client, frozen_clock: FrozenClock) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}

    stale = client.get("/readyz")
    assert stale.status_code == 503
    assert stale.json()["checks"]["worker"] == "stale"  # the kit's view, not ours

    WorkerHeartbeat.objects.create(worker_id="w", at=frozen_clock.now())
    ready = client.get("/readyz")
    assert ready.json()["checks"]["db"] == "ok"
    assert ready.json()["checks"]["worker"] == "ok"

    # The web health check is the database round trip only, unchanged: no worker needed.
    WorkerHeartbeat.objects.all().delete()
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "db": "ok", "time": "2026-01-01T00:00:00Z"}
