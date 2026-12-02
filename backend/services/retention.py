"""Retention policies (ADR 0004, #172): what is erased, and how long after.

A `Policy` names one kind of data, the period it is kept for, which rows have run out
(`due(cutoff)`, `cutoff` = now − period) and how they are erased. `run` walks a tuple of policies
in order — the daily purge (`services.withdrawal.POLICIES`, `manage.py members purge`, the
`auth.members_purge` job) is that one call, so a new rule is one more `Policy`, not one more
branch of a function.

This is the app's own small object, not sandcorp-kit's `kit_privacy` `RetentionPolicy`: that one
writes every erased row to an append-only ledger outside the DB and keeps a `PurgedSubject` row
for each, needs the `kit_privacy` app (its tables and migrations, a ledger folder) and tenant rows
(`TenantScoped`) — right for a few personal-data subjects, wrong for audit events, request-limit
counters and Outbox rows, which are many and hold no subject of their own.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from django.db.models import QuerySet

# A policy covers rows of any model: the queryset type is the model's own.
Rows = QuerySet[Any]  # Any: one alias for every model's queryset


def delete_all(rows: Rows) -> int:
    """The default erase: delete the rows. Returns the count Django reports (cascades included)."""
    deleted, _ = rows.delete()
    return deleted


@dataclass(frozen=True)
class Policy:
    name: str  # the key in the job summary (`members=1 audit_events=0 …`)
    label: str  # the command's line for it
    period: timedelta
    due: Callable[[datetime], Rows]  # rows whose period has run out at `cutoff` = now − period
    erase: Callable[[Rows], int] = delete_all
    # Names the rows (the sub of an account) so the report can list them; none = count only.
    subject: Callable[[Any], str] | None = None  # Any: a row of the policy's model
    unit: str = "건"
    # False: a dry run does not count it (and reports 0) — its rows are not worth a query.
    counted_on_dry_run: bool = True


@dataclass(frozen=True)
class Outcome:
    policy: Policy
    count: int
    subjects: tuple[str, ...] = ()


def run(policies: Iterable[Policy], now: datetime, *, dry_run: bool = False) -> list[Outcome]:
    """Apply `policies` in order as of `now`. With `dry_run`, count only (nothing is erased)."""
    outcomes: list[Outcome] = []
    for policy in policies:
        if dry_run and not policy.counted_on_dry_run:
            outcomes.append(Outcome(policy, 0))
            continue
        rows = policy.due(now - policy.period)
        subjects = tuple(policy.subject(row) for row in rows) if policy.subject else ()
        if dry_run:
            count = len(subjects) if policy.subject else rows.count()
        elif policy.subject:
            policy.erase(rows)
            count = len(subjects)
        else:
            count = policy.erase(rows)
        outcomes.append(Outcome(policy, count, subjects))
    return outcomes
