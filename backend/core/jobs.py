"""Periodic jobs on sandcorp-kit `jobs` (#167). The kit finds this module because `core` is an
installed app (`autodiscover_modules("jobs")`) and runs the jobs in its worker (`kit_worker`).

The body is the same function the `members purge` command and the host cron call
(`services.withdrawal.purge_withdrawn`), so both can run side by side: whoever runs second finds
nothing left to do. Throttle counters are purged inside it (`throttle.purge_stale`), so there
is no separate job for them. Webhook deliveries are not jobs.
"""

from sandcorp_kit.jobs.registry import JobContext, periodic

from services.withdrawal import PurgeReport, purge_withdrawn

MEMBERS_PURGE = "auth.members_purge"


def summarize(report: PurgeReport) -> str:
    """The run's one-line result, kept in the kit's job history (counts only, no accounts)."""
    return (
        f"members={len(report.members)} audit_events={report.audit_events} "
        f"webhook_deliveries={report.webhook_deliveries} webhook_outbox={report.webhook_outbox} "
        f"throttle_counters={report.throttle_counters}"
    )


# 04:10 KST every day. `scope="global"`: the auth server has no per-tenant work (the default
# `tenant` scope would run once per active tenant).
@periodic(MEMBERS_PURGE, cron="10 4 * * *", tz="Asia/Seoul", scope="global")
def members_purge(ctx: JobContext) -> str:
    return summarize(purge_withdrawn())
