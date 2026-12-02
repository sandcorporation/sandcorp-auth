"""How the audit log stores the caller's address (#173, ADR 0004): a member's events keep only
the IPv4 /24 or IPv6 /48 (the kit's `audit.ip.store`); the owner's events and events with no
account keep the address as seen. The address itself (`core.http.client_ip`) and the request
limiter's counters stay exact."""

import pytest
from django.contrib.auth.models import User
from django.test import Client, override_settings

from audit.models import AuditEvent
from core.models import ThrottleCounter
from services import audit
from tests.conftest import OWNER_USERNAME, FrozenClock, use_https

REAL = "203.0.113.7"  # the caller, as the proxy saw it
REAL_V6 = "2001:db8:1234:5678:9abc:def0:1234:5678"
PROXY = "172.17.0.1"  # REMOTE_ADDR: the proxy itself
MEMBER_SUB = "m_01JABCDEFGHJKMNPQRSTVWXYZ0"  # shaped like a member's `sub`


def stored(kind: str, actor: str, ip: str) -> str:
    return audit.record(kind, actor=actor, ip=ip).ip


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        (REAL, "203.0.113.0"),
        ("203.0.113.255", "203.0.113.0"),
        (REAL_V6, "2001:db8:1234::"),
        ("::ffff:203.0.113.7", "203.0.113.0"),
        ("", ""),
        ("not an address", ""),
        ("203.0.113.7:51234", ""),
    ],
)
def test_a_members_event_keeps_only_the_network(ip: str, expected: str, db: None) -> None:
    assert stored(audit.TOKEN_ISSUED, MEMBER_SUB, ip) == expected
    assert AuditEvent.objects.get().ip == expected  # the row, not only the returned object


def test_a_members_social_login_is_cut_down_too(db: None) -> None:
    # `login.*` is not the owner's password kinds: only those six keep the address.
    assert stored(audit.SOCIAL_LOGIN_SUCCEEDED, MEMBER_SUB, REAL) == "203.0.113.0"


@pytest.mark.parametrize("ip", [REAL, REAL_V6, ""])
@pytest.mark.parametrize(
    "actor",
    [
        OWNER_USERNAME,  # the owner
        "client:abc123",  # a machine client
        "",  # no account: a failed social login, a registration, a refused attempt
    ],
)
def test_other_events_keep_the_address_as_seen(actor: str, ip: str, db: None) -> None:
    assert stored(audit.SOCIAL_LOGIN_FAILED, actor, ip) == ip


@pytest.mark.parametrize(
    "kind",
    [
        audit.LOGIN_PASSWORD_FAILED,
        audit.LOGIN_TOTP_FAILED,
        audit.LOGIN_LOCKED,
        audit.LOGIN_DELAYED,
        audit.LOGIN_SUCCEEDED,
        audit.LOGIN_TOTP_ENROLLED,
    ],
)
def test_a_password_login_event_is_never_cut_down_by_the_typed_name(kind: str, db: None) -> None:
    # The name on this form is whatever the caller typed: it cannot pick how its address is kept.
    assert stored(kind, MEMBER_SUB, REAL) == REAL


def test_a_name_that_only_starts_like_a_members_is_not_a_member(db: None) -> None:
    assert stored(audit.TOKEN_ISSUED, "m_not-a-ulid", REAL) == REAL
    assert stored(audit.TOKEN_ISSUED, MEMBER_SUB + "0", REAL) == REAL


def logout(client: Client, *, forwarded: str | None, remote: str = PROXY) -> None:
    client.defaults["REMOTE_ADDR"] = remote
    if forwarded is None:
        client.defaults.pop("HTTP_X_FORWARDED_FOR", None)
    else:
        client.defaults["HTTP_X_FORWARDED_FOR"] = forwarded
    with override_settings(TRUST_X_FORWARDED_FOR=1):
        client.post("/logout")


def test_behind_a_proxy_a_members_event_keeps_the_callers_network(
    member_client: Client, member: User
) -> None:
    # The forged first entry is ignored: the proxy's own entry (the last) is the caller.
    logout(member_client, forwarded=f"198.51.100.1, {REAL}")
    event = AuditEvent.objects.get(kind=audit.LOGOUT)
    assert (event.actor, event.ip) == (member.username, "203.0.113.0")


def test_behind_a_proxy_the_owners_event_keeps_the_exact_address(
    logged_in_client: Client, frozen_clock: FrozenClock
) -> None:
    logout(logged_in_client, forwarded=f"198.51.100.1, {REAL}")
    assert AuditEvent.objects.get(kind=audit.LOGOUT).ip == REAL


@pytest.mark.parametrize(
    "forwarded",
    [
        None,  # no header: the direct peer
        "",
        "not an address",  # broken: the direct peer, never the header's text
        f"{REAL}:4242",  # a port is not an address
    ],
)
def test_a_missing_or_broken_header_falls_back_to_the_direct_peer(
    member_client: Client, forwarded: str | None
) -> None:
    logout(member_client, forwarded=forwarded)
    assert AuditEvent.objects.get(kind=audit.LOGOUT).ip == "172.17.0.0"  # PROXY cut to its /24


def test_the_request_limiter_keeps_counting_the_exact_address(
    member_client: Client, member: User
) -> None:
    # A member's `/token` request: its audit address is cut down, its counter key is not.
    use_https(member_client)
    with override_settings(TRUST_X_FORWARDED_FOR=1):
        member_client.post(
            "/token",
            {"grant_type": "authorization_code"},
            REMOTE_ADDR=PROXY,
            HTTP_X_FORWARDED_FOR=REAL,
        )
        member_client.post("/logout", REMOTE_ADDR=PROXY, HTTP_X_FORWARDED_FOR=REAL)
    assert AuditEvent.objects.get(kind=audit.LOGOUT).ip == "203.0.113.0"
    keys = set(ThrottleCounter.objects.values_list("key", flat=True))
    assert any(key.endswith(f"ip:{REAL}") for key in keys)
    assert not any("203.0.113.0" in key for key in keys)
