"""The retention policy table (#172): the daily purge is `retention.run(POLICIES, now)`."""

from datetime import timedelta

from core.models import ThrottleCounter
from services import audit, retention, throttle
from services.retention import Outcome, Policy
from services.withdrawal import POLICIES, PURGE_AFTER, purge_withdrawn
from tests.conftest import FrozenClock


def test_policies_keep_today_s_periods_and_order() -> None:
    assert [(policy.name, policy.period) for policy in POLICIES] == [
        ("members", PURGE_AFTER),
        ("audit_events", timedelta(days=365)),
        ("webhook_deliveries", PURGE_AFTER),
        ("webhook_outbox", PURGE_AFTER),
        ("throttle_counters", throttle.STALE_AFTER),
    ]
    assert timedelta(days=30) == PURGE_AFTER


def test_report_has_one_outcome_per_policy_in_order(db: None, frozen_clock: FrozenClock) -> None:
    report = purge_withdrawn()

    assert [outcome.policy for outcome in report.outcomes] == list(POLICIES)
    assert all(outcome.count == 0 for outcome in report.outcomes)


def test_dry_run_counts_but_leaves_the_rows_and_skips_request_limit_counters(
    db: None, frozen_clock: FrozenClock
) -> None:
    audit.record(audit.LOGIN_SUCCEEDED, actor="farrar142", ip="203.0.113.1")
    throttle.hit("login", "ip:203.0.113.9")
    frozen_clock.advance(timedelta(days=366).total_seconds())

    dry = purge_withdrawn(dry_run=True)

    assert dry.audit_events == 1
    assert dry.throttle_counters == 0  # not counted on a dry run
    assert ThrottleCounter.objects.count() == 1
    assert purge_withdrawn().throttle_counters == 1


def test_a_new_policy_is_one_more_entry(db: None, frozen_clock: FrozenClock) -> None:
    throttle.hit("login", "ip:203.0.113.9")
    frozen_clock.advance(timedelta(days=2).total_seconds())
    own = Policy("counters", "counters", timedelta(days=1), throttle.stale)

    outcomes = retention.run([own], frozen_clock.now())

    assert outcomes == [Outcome(own, 1)]
    assert not ThrottleCounter.objects.exists()
