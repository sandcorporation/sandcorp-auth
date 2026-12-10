"""Withdrawal of a member (#39, ADR 0004) and the purge of withdrawn accounts.

`withdraw_member` (「내 계정」 → 탈퇴), in one transaction:
- the account becomes inactive (`User.is_active` False, `Member.status` 「탈퇴」, `withdrawn_at`):
  sign-in, `/authorize`, `/token` (code and refresh) and `/userinfo` refuse it, and every
  session of it stops being signed in (Django's ModelBackend drops inactive users);
- every consent is revoked with its refresh token families;
- its social identities are deleted, so the same Google/Kakao account signs up anew (a new
  `sub`, nothing restored, no 「이전 계정」 notice);
- the IP of its audit events is erased;
- `user.deleted` is queued for every client it ever consented to that has a webhook.

`purge_withdrawn` (`manage.py members purge`, daily) erases, PURGE_AFTER after withdrawal, the
email, name, remaining identities, terms agreements and consents; the User and Member rows stay
as the tombstone of the `sub` (never reused), with `withdrawn_at` and `purged_at`. The same run
deletes audit events older than AUDIT_RETENTION, finished webhook deliveries (the old table and
the kit's Outbox rows of `auth.webhook`) older than PURGE_AFTER and idle request-limit counters
(they hold IPs). What is erased and after how long is the table `POLICIES` (see
`services.retention`).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from django.contrib.auth.models import User
from django.db import transaction
from django.db.models import QuerySet
from sandcorp_kit.core.models import Outbox

from accounts.models import ExternalIdentity, Member, Passkey, TermsAgreement
from adapters.clock import get_clock
from audit.models import AuditEvent
from oauth.models import Client, Consent, RefreshTokenFamily, WebhookDelivery
from oauth.tokens import revoke_family
from services import audit, retention, throttle
from services.audit import JSON
from services.consents import revoke_consent
from services.locks import lock_account
from services.retention import Outcome, Policy
from services.webhooks import OUTBOX_TOPIC, enqueue_user_deleted

CONFIRM_PHRASE: Final = "탈퇴합니다"
PURGE_AFTER: Final = timedelta(days=30)
AUDIT_RETENTION: Final = timedelta(days=365)
REVOKE_REASON: Final = "member_withdrawn"


def withdraw_member(user: User) -> bool:
    """Withdraw the member `user` (see the module docstring). Returns False when it was already
    withdrawn (nothing is done then). Callers pass members only."""
    now = get_clock().now()
    sub = user.get_username()
    with transaction.atomic():
        lock_account(user.pk)  # the order is services.locks
        claimed = (
            Member.objects.filter(user_id=user.pk)
            .exclude(status=Member.Status.WITHDRAWN)
            .update(status=Member.Status.WITHDRAWN, withdrawn_at=now)
        )
        if not claimed:
            return False
        User.objects.filter(pk=user.pk).update(is_active=False)
        user.is_active = False
        # Before revoking: every client the member ever consented to hears of it.
        clients = list(Client.objects.filter(consents__user=user).distinct().order_by("pk"))
        for consent in Consent.objects.filter(user=user, revoked_at__isnull=True).select_related(
            "client", "resource"
        ):
            revoke_consent(consent, reason=REVOKE_REASON, actor=sub, ip="")
        for family in RefreshTokenFamily.objects.filter(user=user, revoked_at__isnull=True):
            revoke_family(family, REVOKE_REASON)
        identities: list[JSON] = [
            str(provider)
            for provider in sorted(
                ExternalIdentity.objects.filter(user=user).values_list("provider", flat=True)
            )
        ]
        ExternalIdentity.objects.filter(user=user).delete()
        Passkey.objects.filter(user=user).delete()
        AuditEvent.objects.filter(actor=sub).exclude(ip="").update(ip="")
        queued = enqueue_user_deleted(sub, now, clients)
        audit.record(
            audit.MEMBER_WITHDRAWN,
            actor=sub,
            detail={"identities": identities, "webhooks": queued},
        )
    return True


def _due_members(cutoff: datetime) -> QuerySet[Member]:
    return Member.objects.filter(
        status=Member.Status.WITHDRAWN, withdrawn_at__lte=cutoff, purged_at__isnull=True
    ).select_related("user")


def _erase_members(rows: QuerySet[Member]) -> int:
    for member in rows:
        _purge_member(member)
    return len(rows)


def _finished_deliveries(cutoff: datetime) -> QuerySet[WebhookDelivery]:
    # The old table: only rows that ended (delivered or given up). It is no longer written
    # (the kit's Outbox took over, #169); this clears what is left (dropping it is E6).
    return WebhookDelivery.objects.filter(created_at__lte=cutoff).exclude(
        delivered_at__isnull=True, gave_up_at__isnull=True
    )


def _finished_outbox(cutoff: datetime) -> QuerySet[Outbox]:
    # The kit's Outbox rows that ended (done, dead, unknown: `finished_at` is set); the ones still
    # waiting or sending stay.
    return Outbox.objects.filter(
        topic=OUTBOX_TOPIC, finished_at__isnull=False, finished_at__lte=cutoff
    )


# The daily purge, in this order. Audit events: `<` the cutoff (a day old to the second is kept).
POLICIES: Final = (
    Policy(
        "members",
        "탈퇴 계정",
        PURGE_AFTER,
        _due_members,
        _erase_members,
        subject=lambda member: member.user.get_username(),
        unit="개",
    ),
    Policy(
        "audit_events",
        "감사 기록(1년 지남)",
        AUDIT_RETENTION,
        lambda cutoff: AuditEvent.objects.filter(at__lt=cutoff),
    ),
    Policy("webhook_deliveries", "끝난 웹훅 전송(30일 지남)", PURGE_AFTER, _finished_deliveries),
    Policy("webhook_outbox", "끝난 웹훅 Outbox 행(30일 지남)", PURGE_AFTER, _finished_outbox),
    Policy(
        "throttle_counters",
        "쉬는 요청 제한 카운터",
        throttle.STALE_AFTER,
        throttle.stale,
        counted_on_dry_run=False,
    ),
)


@dataclass
class PurgeReport:
    outcomes: list[Outcome]

    def count(self, name: str) -> int:
        return next(o.count for o in self.outcomes if o.policy.name == name)

    @property
    def members(self) -> list[str]:
        return list(next(o.subjects for o in self.outcomes if o.policy.name == "members"))

    @property
    def audit_events(self) -> int:
        return self.count("audit_events")

    @property
    def webhook_deliveries(self) -> int:
        return self.count("webhook_deliveries")

    @property
    def webhook_outbox(self) -> int:
        return self.count("webhook_outbox")

    @property
    def throttle_counters(self) -> int:
        return self.count("throttle_counters")


def purge_withdrawn(*, dry_run: bool = False) -> PurgeReport:
    """Erase what the retention policies have run out for (`POLICIES`). With `dry_run`, count
    only."""
    return PurgeReport(retention.run(POLICIES, get_clock().now(), dry_run=dry_run))


def _purge_member(member: Member) -> None:
    user = member.user
    now = get_clock().now()
    with transaction.atomic():
        lock_account(user.pk)  # the account before the member row (services.locks)
        claimed = Member.objects.filter(pk=member.pk, purged_at__isnull=True).update(
            purged_at=now, email_verified=False
        )
        if not claimed:
            return
        User.objects.filter(pk=user.pk).update(email="", first_name="", last_name="")
        ExternalIdentity.objects.filter(user=user).delete()
        TermsAgreement.objects.filter(user=user).delete()
        # Consents cascade to their codes, refresh token families and tokens.
        Consent.objects.filter(user=user).delete()
        audit.record(audit.MEMBER_PURGED, actor=user.get_username())
