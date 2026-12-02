"""The members purge as a sandcorp-kit periodic job (#167). The job body is the very function
the `members purge` command and the host cron call, so it must give the same result."""

import io
from datetime import timedelta

from django.apps import apps
from django.contrib.auth.models import User
from django.core.management import call_command
from django.db import connection
from sandcorp_kit.jobs import registry
from sandcorp_kit.jobs.models import JobRun

from accounts.models import Member
from services.withdrawal import withdraw_member
from tests.conftest import FrozenClock

KEY = "auth.members_purge"


def test_jobs_app_installed_and_migrated(db: None) -> None:
    config = apps.get_app_config("kit_jobs")
    assert config.name == "sandcorp_kit.jobs"
    assert "kit_jobs_jobrun" in connection.introspection.table_names()


def test_purge_job_registered() -> None:
    job = registry.get(KEY)

    assert job is not None
    assert job.cron_text == "10 4 * * *"
    assert job.cron.tz.key == "Asia/Seoul"
    assert job.scope == "global"
    # The throttle sweep rides inside the purge; there is no job of its own.
    assert [j.key for j in registry.all_jobs()] == [KEY]


def run_job() -> str:
    out = io.StringIO()
    call_command("kit_jobs", "run", KEY, stdout=out)
    return out.getvalue().strip()


def test_purge_job_runs_service_function(member: User, frozen_clock: FrozenClock) -> None:
    withdraw_member(member)
    frozen_clock.advance(timedelta(days=30).total_seconds())

    result = run_job()

    assert result.startswith(f"{KEY} ok members=1 ")
    assert "audit_events=0" in result
    record = Member.objects.get(user=member)
    assert record.purged_at == frozen_clock.now()
    member.refresh_from_db()
    assert member.email == ""
    run = JobRun.objects.get(key=KEY)
    assert (run.status, run.attempts) == ("ok", 1)


def test_purge_job_before_the_retention_period_purges_nothing(
    member: User, frozen_clock: FrozenClock
) -> None:
    withdraw_member(member)
    frozen_clock.advance(timedelta(days=29).total_seconds())

    assert run_job().startswith(f"{KEY} ok members=0 ")
    assert Member.objects.get(user=member).purged_at is None


def test_purge_job_is_idempotent_with_cron_command(member: User, frozen_clock: FrozenClock) -> None:
    withdraw_member(member)
    frozen_clock.advance(timedelta(days=30).total_seconds())

    assert run_job().startswith(f"{KEY} ok members=1 ")
    out = io.StringIO()
    call_command("members", "purge", stdout=out)  # the host cron's command, second

    assert "탈퇴 계정 0개" in out.getvalue()
    frozen_clock.advance(60)
    assert run_job().startswith(f"{KEY} ok members=0 ")


def test_cron_command_then_job_finds_nothing_left(member: User, frozen_clock: FrozenClock) -> None:
    withdraw_member(member)
    frozen_clock.advance(timedelta(days=30).total_seconds())

    call_command("members", "purge", stdout=io.StringIO())

    assert run_job().startswith(f"{KEY} ok members=0 ")
