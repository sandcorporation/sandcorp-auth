"""Sandcorp members (ADR 0003): accounts next to the owner, made from a social login.

A member is a Django User with a `accounts.Member` row: `username` is its `sub`, an opaque
`m_` + 26-character ULID (Crockford base32) that never changes and is never made from a name or
an email. It has no usable password and is never staff. Its tokens carry the account kind claim
`acct=member` (the owner's tokens carry none, so they stay exactly as before), and it may hold
only `MEMBER_SCOPES` (login and the login info scopes) plus the scopes the requested resource
marked `Scope.members_allowed` (#47; `member_scopes`), never a resource's `admin` or `editor`.
A client gets a code or a token for a member only where `client_accepts_members` says so
(#236, spec #233): a client the administrator registered by its site resource
(`Client.site_resource`) and the resource asked for, a self-registered one by the resource asked
for (`Resource.member_access`).
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Literal

from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.db.models.functions import Lower

from accounts.models import ExternalIdentity, Member
from adapters.clock import get_clock
from adapters.randomness import get_randomness
from oauth.models import NEVER_MEMBER_SCOPES, Client, Resource, Scope
from services import audit
from services.locks import lock_account
from services.member_sub import MEMBER_SUB_PATTERN as MEMBER_SUB_PATTERN
from services.member_sub import MEMBER_SUB_PREFIX as MEMBER_SUB_PREFIX
from services.member_sub import is_member_sub as is_member_sub
from services.oidc import LOGIN_INFO_SCOPES, USERINFO_RESOURCE
from services.terms import needs_terms

type AccountKind = Literal["owner", "member"]

ACCOUNT_KIND_CLAIM: Final = "acct"
MEMBER: Final = "member"
# Resource scopes every member may hold (besides the login info scopes); a resource may allow
# more of its own scopes with `Scope.members_allowed` (#47, `member_scopes`).
MEMBER_RESOURCE_SCOPES: Final = frozenset({"login"})
MEMBER_SCOPES: Final = MEMBER_RESOURCE_SCOPES | LOGIN_INFO_SCOPES

_CROCKFORD: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


class IdentityTaken(Exception):
    """This (provider, provider sub) already belongs to an account."""


class MemberInactive(Exception):
    """The account is inactive: a withdrawn member (#39, ADR 0004) gets nothing any more."""


class MemberClientRefused(Exception):
    """The client does not accept members for this request (`client_accepts_members`)."""


class MemberTermsPending(Exception):
    """The member has not agreed to the current terms (or is still 「동의 대기」, #37)."""


class MemberScopeRefused(Exception):
    """A member asked for scopes only the owner may hold."""

    def __init__(self, scopes: list[str]) -> None:
        super().__init__(" ".join(scopes))
        self.scopes = scopes


@dataclass(frozen=True)
class ExternalProfile:
    """What a provider says about the person at sign-in (#36 fills it from Google/Kakao)."""

    provider: str
    provider_sub: str
    email: str = ""
    email_verified: bool = False
    display_name: str = ""


def new_member_sub() -> str:
    """`m_` + a ULID."""
    return MEMBER_SUB_PREFIX + new_ulid()


def new_ulid() -> str:
    """A ULID: 48-bit milliseconds of `get_clock()` and 80 random bits, Crockford base32."""
    millis = int(get_clock().now().timestamp() * 1000) & ((1 << 48) - 1)
    value = (millis << 80) | int.from_bytes(get_randomness().token_bytes(10), "big")
    chars = []
    for _ in range(26):
        chars.append(_CROCKFORD[value & 31])
        value >>= 5
    return "".join(reversed(chars))


def create_member(profile: ExternalProfile) -> User:
    """A new member account with `profile` as its first identity. Raises IdentityTaken if the
    identity is already linked (to anyone), ValueError for an unknown provider."""
    if profile.provider not in ExternalIdentity.Provider.values:
        raise ValueError(f"unknown provider: {profile.provider!r}")
    now = get_clock().now()
    email = profile.email.strip()
    try:
        with transaction.atomic():
            user = User(
                username=new_member_sub(),
                email=email,
                first_name=profile.display_name.strip()[:150],
                date_joined=now,
            )
            user.set_unusable_password()
            user.save()
            Member.objects.create(
                user=user, created_at=now, email_verified=bool(email) and profile.email_verified
            )
            ExternalIdentity.objects.create(
                user=user,
                provider=profile.provider,
                provider_sub=profile.provider_sub,
                email=email,
                email_verified=profile.email_verified,
                display_name=profile.display_name.strip()[:150],
                linked_at=now,
            )
    except IntegrityError as error:
        if ExternalIdentity.objects.filter(
            provider=profile.provider, provider_sub=profile.provider_sub
        ).exists():
            raise IdentityTaken(f"{profile.provider} identity is already linked") from error
        raise
    return user


def is_member(user: User) -> bool:
    return Member.objects.filter(user_id=user.pk).exists()


def mask_email(email: str) -> str:
    """`ab***@example.com`: keep the first two characters of the local part."""
    local, at, domain = email.partition("@")
    if not at:
        return ""
    return local[:2] + "***" + at + domain


# How the screens name each provider (#143, #152): Korean where the service has a Korean name.
# The login buttons keep each provider's own wording (`_social_button.html`).
PROVIDER_NAMES: Final = {"google": "Google", "kakao": "카카오", "github": "GitHub"}


def provider_name(provider: str) -> str:
    return PROVIDER_NAMES.get(provider, provider)


def account_label(user: User) -> str:
    """A readable, non-secret name for a signed-in account: the masked email, else the label
    of its first login method. Never the opaque `m_…` id."""
    identity = user.identities.order_by("id").first()
    return mask_email(user.email) or (provider_name(identity.provider) if identity else "")


def account_kind(user: User) -> AccountKind:
    """`member` for a member, `owner` for the owner (the superuser without a Member row)."""
    if is_member(user):
        return "member"
    if user.is_superuser:
        return "owner"
    raise RuntimeError(f"account {user.pk} is neither the owner nor a member")


def member_email_verified(user: User) -> bool:
    member = Member.objects.filter(user_id=user.pk).first()
    return member is not None and member.email_verified


def opened_scopes(resource: Resource) -> frozenset[str]:
    """The scopes *of this resource* marked `members_allowed` (#47). The same name in another
    resource does not count. Reads `resource.scopes.all()`, so prefetched scopes cost no query."""
    return frozenset(
        scope.name
        for scope in resource.scopes.all()
        if scope.members_allowed and scope.name not in NEVER_MEMBER_SCOPES
    )


def member_scopes(resource: Resource) -> frozenset[str]:
    """The scope names a member may hold in a request for `resource`: `MEMBER_SCOPES` plus
    `opened_scopes`."""
    return MEMBER_SCOPES | opened_scopes(resource)


def self_registered_accepts(client: Client, scopes: list[str], resource: Resource) -> bool:
    """A public client that registered itself (DCR, CIMD), asking a resource set to 「모든 AI
    앱까지」 for scopes that resource opened, at least one (#231)."""
    return (
        client.is_public
        and client.registered_via in (Client.Via.DCR, Client.Via.CIMD)
        and resource.member_access == Resource.MemberAccess.ALL_APPS
        and bool(scopes)
        and set(scopes) <= opened_scopes(resource)
    )


_OPEN_TO_OUR_SITES: Final = (Resource.MemberAccess.OUR_SITES, Resource.MemberAccess.ALL_APPS)


def client_accepts_members(client: Client, scopes: list[str], resource: Resource) -> bool:
    """Whether `client` takes a member for `scopes` of `resource`: the decision every login
    uses (rows 1-5 of the rule table of spec #233). /authorize, /token, the token generator and
    the login screen all ask here; what a member may hold at all is `member_scopes`.

    A client the administrator registered takes a member when its site resource
    (`Client.site_resource`) is linked and open (「우리 사이트만」 or more) and so is the resource
    asked for; the login info resource, asked for by name or not at all, is not asked whether it
    is open. A self-registered client is `self_registered_accepts`; a machine client takes
    nobody."""
    if client.kind == Client.Kind.MACHINE:
        return False
    if client.registered_via != Client.Via.ADMIN:
        return self_registered_accepts(client, scopes, resource)
    site = client.site_resource
    if site is None or site.member_access not in _OPEN_TO_OUR_SITES:
        return False
    return resource.url == USERINFO_RESOURCE or resource.member_access in _OPEN_TO_OUR_SITES


def client_accepts_members_by_mark(client: Client, scopes: list[str], resource: Resource) -> bool:
    """Not a login's decision: what logins decided before #236, by the client's
    `allows_members` mark. Only `manage.py compare_member_rules` calls it, to show what a
    change of settings or a return to the previous release would do."""
    return client.allows_members or self_registered_accepts(client, scopes, resource)


type MemberDecision = Callable[[Client, list[str], Resource], bool]


def check_member_request(
    client: Client, scopes: list[str], resource: Resource, accepts: MemberDecision
) -> None:
    """What a member may get from `client` whoever they are: `accepts` takes the request, and
    every scope is a member scope for `resource` (`member_scopes`). Raises MemberClientRefused /
    MemberScopeRefused, in that order."""
    if not accepts(client, scopes, resource):
        raise MemberClientRefused(client.client_id)
    refused = sorted(set(scopes) - member_scopes(resource))
    if refused:
        raise MemberScopeRefused(refused)


def check_member_grant(user: User, client: Client, scopes: list[str], resource: Resource) -> None:
    """For a member: the client must accept members for this request
    (`client_accepts_members`), every scope must be a member scope for `resource`
    (`member_scopes`), and it must have agreed to the current terms (#37). Raises
    MemberClientRefused / MemberScopeRefused / MemberTermsPending, in that order; does nothing
    for the owner. An inactive account (a withdrawn member, #39) is refused first:
    MemberInactive."""
    if not user.is_active or not User.objects.filter(pk=user.pk, is_active=True).exists():
        raise MemberInactive(user.get_username())
    if not is_member(user):
        return
    check_member_request(client, scopes, resource, client_accepts_members)
    if needs_terms(user):
        raise MemberTermsPending(user.username)


# Said wherever the old mark is set or shown.
ALLOWS_MEMBERS_NOTICE: Final = (
    "「일반 사용자 허용」(allows_members)은 로그인에 효과가 없습니다. 일반 사용자를 받으려면 "
    "`clients site-resource`로 사이트 리소스에 잇고, `resources member-access`로 리소스의 "
    "「일반 사용자 허용」을 정하세요."
)


def set_allows_members(client: Client, allowed: bool, *, actor: str, ip: str = "") -> None:
    """Turn the client's old "allows members" mark on or off, with an audit record. No login
    reads it (#236); the previous release does."""
    Client.objects.filter(pk=client.pk).update(allows_members=allowed)
    client.allows_members = allowed
    record_members_changed(client, actor=actor, ip=ip)


def record_members_changed(client: Client, *, actor: str, ip: str = "") -> None:
    audit.record(
        audit.CLIENT_MEMBERS_CHANGED,
        actor=actor,
        client_id=client.client_id,
        ip=ip,
        detail={"client_id": client.client_id, "allows_members": client.allows_members},
    )


class ScopeNeverForMembers(Exception):
    """`admin` and `editor` can never be marked for members (ADR 0003)."""


def set_scope_members_allowed(scope: Scope, allowed: bool, *, actor: str, ip: str = "") -> None:
    """Turn the scope's "members allowed" mark on or off (#47), with an audit record."""
    if allowed and scope.name in NEVER_MEMBER_SCOPES:
        raise ScopeNeverForMembers(scope.name)
    Scope.objects.filter(pk=scope.pk).update(members_allowed=allowed)
    scope.members_allowed = allowed
    record_scope_members_changed(scope, actor=actor, ip=ip)


def record_scope_members_changed(scope: Scope, *, actor: str, ip: str = "") -> None:
    audit.record(
        audit.SCOPE_MEMBERS_CHANGED,
        actor=actor,
        ip=ip,
        detail={
            "resource": scope.resource.url,
            "scope": scope.name,
            "members_allowed": scope.members_allowed,
        },
    )


class UnknownMemberAccess(Exception):
    """Not one of `Resource.MemberAccess`."""


class LoginInfoResourceClosed(Exception):
    """The internal login info resource (`USERINFO_RESOURCE`) cannot be opened (#231)."""


def check_member_access(url: str, access: str) -> None:
    """Raise UnknownMemberAccess or LoginInfoResourceClosed unless the resource at `url` may be
    set to `access`."""
    if access not in Resource.MemberAccess.values:
        raise UnknownMemberAccess(
            f"일반 사용자 허용 값이 아닙니다: {access} ({', '.join(Resource.MemberAccess.values)})"
        )
    if url == USERINFO_RESOURCE and access != Resource.MemberAccess.CLOSED:
        raise LoginInfoResourceClosed(f"로그인 정보용 내부 리소스는 열 수 없습니다: {url}")


def set_resource_member_access(
    resource: Resource, access: str, *, actor: str, ip: str = ""
) -> None:
    """Set who may connect for members to `resource` (#231), with an audit record. Lowering it
    ends the connections that needed it at their next refresh. Raises what `check_member_access`
    raises."""
    check_member_access(resource.url, access)
    previous = resource.member_access
    if access == previous:
        return
    Resource.objects.filter(pk=resource.pk).update(member_access=access)
    resource.member_access = access
    record_member_access_changed(resource, previous, actor=actor, ip=ip)


def record_member_access_changed(
    resource: Resource, previous: str, *, actor: str, ip: str = ""
) -> None:
    audit.record(
        audit.RESOURCE_MEMBER_ACCESS_CHANGED,
        actor=actor,
        ip=ip,
        detail={
            "resource": resource.url,
            "member_access": resource.member_access,
            "previous": previous,
        },
    )


EMAIL_MAX_LENGTH: Final = 254  # django.contrib.auth User.email


class InvalidEmail(Exception):
    pass


class EmailTaken(Exception):
    pass


def set_member_email(user: User, email: str, *, ip: str = "") -> bool:
    """The member types (or changes) their account email on 「내 계정」: it is theirs, not the
    provider's word, so it is kept unverified. The same address again (case and surrounding
    spaces aside, #158) changes nothing and keeps the verified mark; returns whether it changed.
    Raises InvalidEmail, EmailTaken (another member has it). Callers pass members only."""
    cleaned = email.strip()
    try:
        validate_email(cleaned)
    except ValidationError as error:
        raise InvalidEmail(cleaned) from error
    if len(cleaned) > EMAIL_MAX_LENGTH:
        raise InvalidEmail(cleaned)
    with transaction.atomic():
        lock_account(user.pk)
        current = User.objects.values_list("email", flat=True).get(pk=user.pk)
        if current.strip().lower() == cleaned.lower():
            user.email = current
            return False
        taken = (
            User.objects.alias(e=Lower("email"))
            .filter(e=cleaned.lower(), member__isnull=False, is_active=True)
            .exclude(pk=user.pk)
            .exists()
        )
        if taken:
            raise EmailTaken(cleaned)
        user.email = cleaned
        user.save(update_fields=["email"])
        Member.objects.filter(user_id=user.pk).update(email_verified=False)
    audit.record(audit.MEMBER_EMAIL_CHANGED, actor=user.get_username(), ip=ip)
    return True
