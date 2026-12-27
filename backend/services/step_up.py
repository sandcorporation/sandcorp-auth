"""The owner's two kinds of session (#100).

The owner may sign in with a password + TOTP (the login screen) or, since #100, with a social
login linked to the owner account. A session is *strong* when it passed password + TOTP within
`STEP_UP_SECONDS`; the mark lives in the session (`mark_strong`), set only by the password +
TOTP login and dropped by a social login.

Without a strong session the owner gets only a member-level grant (`member_level`: a client
marked `allows_members`, scopes within `member_scopes(resource)`). That is narrower than what a
member may get: a resource's opening to self-registered apps (`all_apps`, #231,
`services.members.client_accepts_members`) does not count for the owner.
Everything else — the admin screens, owner-only clients and scopes — sends the owner to the
password + TOTP screen first (step-up) and back afterwards. Codes and refresh tokens issued in
such a session are marked `via_social`, and their tokens carry `amr: ["fed"]`. Those from a
passkey session are marked `via_passkey` and carry `amr: ["pop"]` (#212).

A passkey sign-in (#210) is the third kind: `mark_passkey` keeps its time (`PASSKEY_AUTH_KEY`) and
drops the password + TOTP mark, and `mark_strong` drops the passkey mark; a social login drops
both. `is_strong_session` is the one question "does this session open the owner's things": a
live password + TOTP mark, or a live passkey mark where a passkey may stand in for it — always
for the admin and 「내 계정」 (no app), for an app only where `passkey_opens_app` says so.
"""

from typing import Final

from django.conf import settings
from django.contrib.auth.models import User
from django.http import HttpRequest

from adapters.clock import get_clock
from oauth.models import Client, Resource
from services.members import client_accepts_members_by_resource, is_member, member_scopes

STRONG_AUTH_KEY: Final = "accounts.strong_auth_at"
PASSKEY_AUTH_KEY: Final = "accounts.passkey_auth_at"
# RFC 8176 "fed": the sign-in was a federated (social) login.
SOCIAL_AMR: Final = ("fed",)
# RFC 8176 "pop": proof of possession of a key — a passkey sign-in (device-bound or synced).
PASSKEY_AMR: Final = ("pop",)


def step_up_seconds() -> int:
    return int(getattr(settings, "STEP_UP_SECONDS", settings.SESSION_COOKIE_AGE))


def mark_strong(request: HttpRequest) -> None:
    """Call right after `login()` of a password + TOTP sign-in."""
    request.session[STRONG_AUTH_KEY] = int(get_clock().now().timestamp())
    request.session.pop(PASSKEY_AUTH_KEY, None)  # the newest sign-in decides


def drop_strong(request: HttpRequest) -> None:
    """A social login: neither a password + TOTP nor a passkey mark survives."""
    request.session.pop(STRONG_AUTH_KEY, None)
    request.session.pop(PASSKEY_AUTH_KEY, None)


def mark_passkey(request: HttpRequest) -> None:
    """Call right after `login()` of a passkey sign-in."""
    request.session[PASSKEY_AUTH_KEY] = int(get_clock().now().timestamp())
    request.session.pop(STRONG_AUTH_KEY, None)


def _alive(request: HttpRequest, key: str) -> bool:
    at = request.session.get(key)
    if not isinstance(at, int) or isinstance(at, bool):
        return False
    age = get_clock().now().timestamp() - at
    return 0 <= age <= step_up_seconds()


def has_strong_auth(request: HttpRequest) -> bool:
    """A live password + TOTP mark (not a passkey)."""
    return _alive(request, STRONG_AUTH_KEY)


def has_passkey_auth(request: HttpRequest) -> bool:
    return _alive(request, PASSKEY_AUTH_KEY)


def passkey_opens_app(client: Client) -> bool:
    """Whether a passkey session stands in for password + TOTP at this app's `/authorize`:
    the app's switch (`Client.passkey_step_up`, 「패스키로 step-up 대신」)."""
    return client.passkey_step_up


def is_strong_session(request: HttpRequest, client: Client | None = None) -> bool:
    """Password + TOTP is live, or a passkey is live and may stand in for it: with no `client`
    (the admin, 「내 계정」) always, for an app's `/authorize` where `passkey_opens_app`."""
    if has_strong_auth(request):
        return True
    return has_passkey_auth(request) and (client is None or passkey_opens_app(client))


def is_weak_owner_session(request: HttpRequest, client: Client | None = None) -> bool:
    """The signed-in owner whose session is not strong (`is_strong_session`): a social login
    session, or a passkey one where the passkey does not count."""
    user = request.user
    return (
        isinstance(user, User)
        and user.is_authenticated
        and not is_member(user)
        and not is_strong_session(request, client)
    )


def passkey_session(request: HttpRequest, client: Client) -> bool:
    """The session that is asking at `client`'s `/authorize` is a passkey one that counts there:
    a live passkey mark (never together with a password + TOTP mark) and, for the owner, an app
    whose switch is on. A member's passkey sign-in always counts (the switch is about the
    owner's step-up, #213). A code issued now is `via_passkey`."""
    if not has_passkey_auth(request) or has_strong_auth(request):
        return False
    user = request.user
    return (isinstance(user, User) and is_member(user)) or passkey_opens_app(client)


def member_level(client: Client, scopes: list[str], resource: Resource) -> bool:
    """True when this grant is one the owner may take without a strong session: the client is
    marked `allows_members` and every scope is a member scope for `resource`."""
    return client.allows_members and set(scopes) <= member_scopes(resource)


def member_level_by_resource(client: Client, scopes: list[str], resource: Resource) -> bool:
    """The decision of spec #233 for a weak owner session (rows 7-8), to replace `member_level`
    in deploy B (#236); only `manage.py compare_member_rules` calls it yet. With a client the
    administrator registered, what a member could get
    (`client_accepts_members_by_resource`); with a self-registered one, nothing (step-up)."""
    return (
        client.registered_via == Client.Via.ADMIN
        and client_accepts_members_by_resource(client, scopes, resource)
        and set(scopes) <= member_scopes(resource)
    )
