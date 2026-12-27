"""The audit log: `record(kind, ...)` writes one `audit.AuditEvent` at `get_clock().now()`.

`kind` is a free string; the ones in use are the constants below (later tickets add theirs,
e.g. `token.issued`). Never put a secret (password, TOTP code, token) in `detail`: keys that
look like one are refused.
"""

from collections.abc import Mapping
from typing import Final

from sandcorp_kit.audit.ip import store as store_ip

from adapters.clock import get_clock
from audit.models import AuditEvent
from services.member_sub import is_member_sub

type JSON = str | int | float | bool | None | list[JSON] | dict[str, JSON]

LOGIN_PASSWORD_FAILED: Final = "login.password_failed"
LOGIN_TOTP_FAILED: Final = "login.totp_failed"
LOGIN_LOCKED: Final = "login.locked"
LOGIN_DELAYED: Final = "login.delayed"
LOGIN_SUCCEEDED: Final = "login.succeeded"
LOGIN_TOTP_ENROLLED: Final = "login.totp_enrolled"
LOGOUT: Final = "logout"
CLIENT_REGISTERED: Final = "client.registered"
CLIENT_CIMD_REJECTED: Final = "client.cimd_rejected"
CLIENT_CREATED: Final = "client.created"
CLIENT_SECRET_ROTATED: Final = "client.secret_rotated"
CLIENT_MEMBERS_CHANGED: Final = "client.members_changed"
CLIENT_LOGOUT_URIS_CHANGED: Final = "client.logout_uris_changed"
CLIENT_SITE_RESOURCE_CHANGED: Final = "client.site_resource_changed"
SCOPE_MEMBERS_CHANGED: Final = "scope.members_changed"
RESOURCE_MACHINE_TOKEN_ALG_CHANGED: Final = "resource.machine_token_alg_changed"
RESOURCE_MEMBER_ACCESS_CHANGED: Final = "resource.member_access_changed"
CONSENT_GRANTED: Final = "consent.granted"
CONSENT_DENIED: Final = "consent.denied"
AUTHORIZATION_CODE_ISSUED: Final = "authorization_code.issued"
TOKEN_ISSUED: Final = "token.issued"
TOKEN_CODE_REUSE_DETECTED: Final = "token.code_reuse_detected"
TOKEN_REFRESHED: Final = "token.refreshed"
TOKEN_REFRESH_GRACE: Final = "token.refresh_grace"
TOKEN_REUSE_DETECTED: Final = "token.reuse_detected"
TOKEN_REVOKED: Final = "token.revoked"
CONSENT_REVOKED: Final = "consent.revoked"
SOCIAL_LOGIN_SUCCEEDED: Final = "login.social_succeeded"
SOCIAL_LOGIN_FAILED: Final = "login.social_failed"
MEMBER_CREATED: Final = "member.created"
IDENTITY_LINKED: Final = "identity.linked"
IDENTITY_UNLINKED: Final = "identity.unlinked"
MEMBER_EMAIL_CHANGED: Final = "member.email_changed"
TERMS_REGISTERED: Final = "terms.registered"
TERMS_AGREED: Final = "terms.agreed"
CLIENT_WEBHOOK_CHANGED: Final = "client.webhook_changed"
MEMBER_WITHDRAWN: Final = "member.withdrawn"
MEMBER_PURGED: Final = "member.purged"
MEMBER_MERGED: Final = "member.merged"
PASSKEY_ADDED: Final = "passkey.added"
PASSKEY_RENAMED: Final = "passkey.renamed"
PASSKEY_REMOVED: Final = "passkey.removed"
LOGIN_PASSKEY_SUCCEEDED: Final = "login.passkey_succeeded"
LOGIN_PASSKEY_FAILED: Final = "login.passkey_failed"

# The password login form takes any name: the one typed there picks nothing about how its
# address is kept (only the owner has a password), so these kinds always keep the address.
OWNER_LOGIN_KINDS: Final = frozenset(
    {
        LOGIN_PASSWORD_FAILED,
        LOGIN_TOTP_FAILED,
        LOGIN_LOCKED,
        LOGIN_DELAYED,
        LOGIN_SUCCEEDED,
        LOGIN_TOTP_ENROLLED,
    }
)

SECRET_KEYS: Final = frozenset({"password", "code", "token", "secret", "otp"})


def stored_ip(kind: str, actor: str, ip: str) -> str:
    """The address as the log keeps it (ADR 0004). A member's event keeps the network only
    (IPv4 /24, IPv6 /48; the kit's `audit.ip.store` with `AUDIT.IP_STORAGE = "truncate"`), because
    a withdrawal only clears what `actor = sub` names and a trimmed address names no one. The
    owner's, a machine client's and no-account events (a failed login, a registration) keep the
    address as seen: they are what a security investigation reads, and the owner never withdraws.
    The request limiter counts the exact address; it does not come through here."""
    if is_member_sub(actor) and kind not in OWNER_LOGIN_KINDS:
        return store_ip(ip)
    return ip


def record(
    kind: str,
    *,
    actor: str = "",
    client_id: str = "",
    ip: str = "",
    detail: Mapping[str, JSON] | None = None,
) -> AuditEvent:
    detail = dict(detail or {})
    leaked = [key for key in detail if any(word in key.lower() for word in SECRET_KEYS)]
    if leaked:
        raise ValueError(f"audit detail must not carry secrets: {leaked}")
    return AuditEvent.objects.create(
        at=get_clock().now(),
        kind=kind,
        actor=actor[:150],
        client_id=client_id,
        ip=stored_ip(kind, actor, ip),
        detail=detail,
    )
