"""The old member decision beside the one logins use (#235, spec #233), over what is in the
database now. Read only. No rule is written here: the outcomes come from the functions
`/authorize` and `/token` call (`services.members`, `services.step_up`) and from the ones they
called before #236 (`…_by_mark`), which the previous release still does. Deploy C deletes this
module with the command.

Compared: every active client that can send someone to `/authorize` × every resource (the login
info resource also without a `resource` parameter) × the scope bundles it may ask of it × the
owner, the owner's social login session, a member.

A decision looks at a scope only through the kind of scope it is, so bundles are built from one
scope of each kind (`scope_bundles`; `tests/test_member_rules.py` holds this against every
subset). A differing bundle is left out when a smaller one inside it already shows the same
change. Queries do not grow with the number of clients, resources or scopes.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import combinations
from typing import Final, Literal

from oauth.models import Client, Consent, Resource
from services import members, step_up
from services.oidc import LOGIN_INFO_SCOPES, OPENID, USERINFO_RESOURCE
from services.scope_request import ScopeRequestRefused, asked_resources, check_scope_request

type Account = Literal["owner", "owner_social", "member"]
type Outcome = Literal["받음", "거절", "step-up"]

ACCOUNTS: Final[tuple[Account, ...]] = ("owner", "owner_social", "member")


@dataclass(frozen=True)
class Difference:
    client: Client
    resource_url: str | None  # None: the request names no `resource`
    scopes: tuple[str, ...]
    account: Account
    old: Outcome
    new: Outcome
    # A live consent of this account kind for the client and the resource: a connection in use.
    consented: bool


@dataclass(frozen=True)
class Comparison:
    compared: int
    differences: list[Difference]
    # Active clients with `allows_members` on and no site resource.
    unlinked_allows_members: int


def _member(
    client: Client, scopes: list[str], resource: Resource, accepts: members.MemberDecision
) -> Outcome:
    try:
        members.check_member_request(client, scopes, resource, accepts)
    except members.MemberClientRefused, members.MemberScopeRefused:
        return "거절"
    return "받음"


def outcomes(
    client: Client, scopes: list[str], resource: Resource, account: Account
) -> tuple[Outcome, Outcome]:
    """(old, new) for this request of a signed-in `account`. A member has agreed to the terms
    and is active: neither decision differs on that."""
    if account == "owner":  # a strong session: no client decision is asked, before or after
        return "받음", "받음"
    if account == "member":
        return (
            _member(client, scopes, resource, members.client_accepts_members_by_mark),
            _member(client, scopes, resource, members.client_accepts_members),
        )
    return (
        "받음" if step_up.member_level_by_mark(client, scopes, resource) else "step-up",
        "받음" if step_up.member_level(client, scopes, resource) else "step-up",
    )


def scope_bundles(client: Client, resource: Resource) -> list[list[str]]:
    """The scope bundles worth comparing that `client` may ask of `resource`: every combination,
    that `/authorize` takes, of one scope of each kind (`openid`, other login info or a scope of
    the resource; a member scope or not; opened or not)."""
    own = frozenset(scope.name for scope in resource.scopes.all())
    member = members.member_scopes(resource)
    opened = members.opened_scopes(resource)
    kinds: dict[tuple[bool, ...], str] = {}
    for name in sorted(own | LOGIN_INFO_SCOPES):
        kind = (
            name == OPENID,
            name in LOGIN_INFO_SCOPES,
            name in member,
            name in opened,
        )
        kinds.setdefault(kind, name)
    chosen = sorted(kinds.values())
    bundles = []
    for size in range(1, len(chosen) + 1):
        for bundle in combinations(chosen, size):
            try:
                check_scope_request(list(bundle), client, resource.url, own)
            except ScopeRequestRefused:
                continue
            bundles.append(list(bundle))
    return bundles


def _requests(client: Client, resource: Resource) -> Iterator[tuple[str | None, list[str]]]:
    """(the `resource` parameter, the scopes) `client` may send to mean `resource`, smaller
    bundles first."""
    for bundle in scope_bundles(client, resource):
        yield resource.url, bundle
        if resource.url == USERINFO_RESOURCE and asked_resources([], bundle):
            yield None, bundle


def _live_consents() -> set[tuple[int, int, bool]]:
    """(client, resource, the account is a member) of every live consent."""
    live = Consent.objects.filter(revoked_at__isnull=True)
    return {
        (client, resource, member is not None)
        for client, resource, member in live.values_list("client_id", "resource_id", "user__member")
    }


def compare() -> Comparison:
    clients = list(
        Client.objects.filter(active=True)
        .select_related("site_resource")
        .order_by("created_at", "pk")
    )
    resources = list(Resource.objects.prefetch_related("scopes").order_by("url"))
    consents = _live_consents()
    compared = 0
    differences: list[Difference] = []
    for client in clients:
        if not client.check_response_type("code"):  # a machine client never asks /authorize
            continue
        for resource in resources:
            found: list[Difference] = []
            for parameter, scopes in _requests(client, resource):
                for account in ACCOUNTS:
                    compared += 1
                    old, new = outcomes(client, scopes, resource, account)
                    if old == new or _shown(found, parameter, scopes, account, old, new):
                        continue
                    consented = (client.pk, resource.pk, account == "member") in consents
                    found.append(
                        Difference(client, parameter, tuple(scopes), account, old, new, consented)
                    )
            differences += found
    unlinked = sum(1 for c in clients if c.allows_members and c.site_resource is None)
    return Comparison(compared, differences, unlinked)


def _shown(
    found: list[Difference],
    parameter: str | None,
    scopes: list[str],
    account: Account,
    old: Outcome,
    new: Outcome,
) -> bool:
    """A smaller bundle inside `scopes` already shows the same change."""
    return any(
        (d.resource_url, d.account, d.old, d.new) == (parameter, account, old, new)
        and set(d.scopes) <= set(scopes)
        for d in found
    )
