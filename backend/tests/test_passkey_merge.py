"""Passkeys when accounts end (#215, spec #210): `members merge` moves the member's passkeys to
the owner (each keeps its own `user_handle`) and stops, changing nothing, when the two together
would pass the limit (`--dry-run` judges the same); a withdrawal deletes the member's passkeys."""

from io import StringIO

import pytest
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.test import Client

from accounts.models import Passkey
from audit.models import AuditEvent
from services import audit
from services.merge import MergeRefused, merge_member_into_owner
from services.passkeys import MAX_PASSKEYS
from services.withdrawal import withdraw_member
from tests.conftest import OWNER_USERNAME, make_member, use_https
from tests.fake_authenticator import FakeAuthenticator
from tests.test_passkey_manage import fill, make_passkey
from tests.test_passkeys import add_passkey, sign_in

pytestmark = pytest.mark.django_db

MEMBER_HANDLE = b"m" * 32
OWNER_HANDLE = b"o" * 32


@pytest.fixture
def source(owner: User) -> User:
    """A Kakao member (the owner exists so it can be merged into)."""
    return make_member("kakao", "4123456789")


def with_handle(user: User, handle: bytes, count: int = 1) -> list[Passkey]:
    rows = [make_passkey(user, f"기기 {index}") for index in range(count)]
    Passkey.objects.filter(pk__in=[row.pk for row in rows]).update(user_handle=handle)
    return rows


def run_merge(source: User, *extra: str) -> str:
    out = StringIO()
    call_command(
        "members", "merge", "--from", source.username, "--into", OWNER_USERNAME, *extra, stdout=out
    )
    return out.getvalue()


# --- merging ---------------------------------------------------------------------------------


def test_merge_moves_the_passkeys_and_each_keeps_its_own_user_handle(
    owner: User, source: User
) -> None:
    moved = with_handle(source, MEMBER_HANDLE, 2)
    kept = with_handle(owner, OWNER_HANDLE)[0]
    credentials = {bytes(row.credential_id) for row in moved}

    report = merge_member_into_owner(source.username, OWNER_USERNAME)

    assert report.passkeys == 2
    assert {bytes(p.credential_id) for p in Passkey.objects.filter(user=owner)} == credentials | {
        bytes(kept.credential_id)
    }
    assert {bytes(p.user_handle) for p in Passkey.objects.filter(pk__in=[r.pk for r in moved])} == {
        MEMBER_HANDLE
    }
    assert bytes(Passkey.objects.get(pk=kept.pk).user_handle) == OWNER_HANDLE
    assert not User.objects.filter(pk=source.pk).exists()
    assert Passkey.objects.count() == 3  # nothing was deleted with the member


def test_merge_dry_run_counts_the_passkeys_and_moves_none(owner: User, source: User) -> None:
    with_handle(source, MEMBER_HANDLE, 2)

    text = run_merge(source, "--dry-run")

    assert "패스키 2개" in text
    assert Passkey.objects.filter(user=source).count() == 2
    assert not Passkey.objects.filter(user=owner).exists()


def test_merge_prints_the_moved_passkeys_count(owner: User, source: User) -> None:
    with_handle(source, MEMBER_HANDLE, 1)

    assert "패스키 1개" in run_merge(source)


def test_the_merge_audit_record_counts_the_passkeys_without_naming_them(
    owner: User, source: User
) -> None:
    with_handle(source, MEMBER_HANDLE, 2)

    merge_member_into_owner(source.username, OWNER_USERNAME)

    detail = AuditEvent.objects.get(kind=audit.MEMBER_MERGED).detail
    assert detail["passkeys"] == 2


def test_merge_may_reach_exactly_the_limit(owner: User, source: User) -> None:
    fill(owner, MAX_PASSKEYS - 2)
    with_handle(source, MEMBER_HANDLE, 2)

    merge_member_into_owner(source.username, OWNER_USERNAME)

    assert Passkey.objects.filter(user=owner).count() == MAX_PASSKEYS


@pytest.mark.parametrize("dry_run", [False, True])
def test_merge_over_the_limit_changes_nothing_and_exits_with_the_reason(
    owner: User, source: User, dry_run: bool
) -> None:
    fill(owner, MAX_PASSKEYS - 1)
    with_handle(source, MEMBER_HANDLE, 2)

    with pytest.raises(CommandError, match="10"):
        run_merge(source, *(["--dry-run"] if dry_run else []))

    assert User.objects.filter(pk=source.pk).exists()
    assert Passkey.objects.filter(user=source).count() == 2
    assert Passkey.objects.filter(user=owner).count() == MAX_PASSKEYS - 1
    assert not AuditEvent.objects.filter(kind=audit.MEMBER_MERGED).exists()


def test_merge_over_the_limit_raises_merge_refused(owner: User, source: User) -> None:
    fill(owner, MAX_PASSKEYS)
    with_handle(source, MEMBER_HANDLE, 1)

    with pytest.raises(MergeRefused):
        merge_member_into_owner(source.username, OWNER_USERNAME)


def test_a_moved_passkey_signs_the_owner_in(
    logged_in_client: Client,  # the owner has TOTP enrolled
    owner: User,
    source: User,
    fake_authenticator: FakeAuthenticator,
) -> None:
    member_browser = use_https(Client())
    member_browser.force_login(source)
    assert add_passkey(member_browser, fake_authenticator).status_code == 200
    handle = bytes(Passkey.objects.get().user_handle)

    merge_member_into_owner(source.username, OWNER_USERNAME)
    browser = use_https(Client())
    done = sign_in(browser, fake_authenticator)

    assert done.status_code == 200, done.content
    assert browser.session["_auth_user_id"] == str(owner.pk)
    assert bytes(Passkey.objects.get().user_handle) == handle


# --- withdrawing -----------------------------------------------------------------------------


def test_withdrawal_deletes_the_members_passkeys_only(source: User) -> None:
    other = make_member("kakao", "777")
    with_handle(source, MEMBER_HANDLE, 2)
    survivor = with_handle(other, OWNER_HANDLE)[0]

    assert withdraw_member(source) is True

    assert not Passkey.objects.filter(user=source).exists()
    assert list(Passkey.objects.all()) == [survivor]


def test_a_deleted_credential_no_longer_signs_in(
    source: User, fake_authenticator: FakeAuthenticator
) -> None:
    member_browser = use_https(Client())
    member_browser.force_login(source)
    assert add_passkey(member_browser, fake_authenticator).status_code == 200

    withdraw_member(source)
    browser = use_https(Client())
    done = sign_in(browser, fake_authenticator)

    assert done.status_code == 400 and "_auth_user_id" not in browser.session
    assert AuditEvent.objects.get(kind=audit.LOGIN_PASSKEY_FAILED).detail == {
        "reason": "unknown_credential"
    }
