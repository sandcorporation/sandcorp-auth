"""Managing passkeys (#214, spec #210): renaming and removing in 「내 계정」, the limit of 10 per
account (at the start and at the end of an add), the owner's step-up when the session came from a
social login, and the audit trail (the passkey pk only). The browser is `fake_authenticator`."""

import os
from datetime import UTC, datetime

import pytest
from django.contrib.auth.models import User
from django.test import Client

from accounts.models import Passkey
from audit.models import AuditEvent
from services import audit
from services.passkeys import MAX_PASSKEYS
from tests.conftest import make_member, use_https
from tests.fake_authenticator import FakeAuthenticator
from tests.test_owner_social import members_app, social_owner  # noqa: F401  (fixtures)
from tests.test_passkeys import (
    NAME,
    REGISTER,
    add_passkey,
    post_json,
    sign_in,
)

pytestmark = pytest.mark.django_db

LIMIT_MESSAGE = "패스키는 10개까지 등록할 수 있습니다."
SINCE = datetime(2026, 1, 1, tzinfo=UTC)


def make_passkey(user: User, name: str = NAME) -> Passkey:
    return Passkey.objects.create(
        user=user,
        credential_id=os.urandom(32),
        public_key=b"x",
        user_handle=b"h" * 32,
        name=name,
        created_at=SINCE,
    )


def fill(user: User, count: int) -> None:
    for index in range(count):
        make_passkey(user, f"기기 {index}")


def rename_url(passkey: Passkey) -> str:
    return f"/account/passkeys/{passkey.pk}/rename"


def remove_url(passkey: Passkey) -> str:
    return f"/account/passkeys/{passkey.pk}/remove"


# --- renaming --------------------------------------------------------------------------------


def test_a_member_renames_a_passkey_and_it_is_audited_with_the_pk_only(
    member_client: Client, member: User
) -> None:
    passkey = make_passkey(member)

    response = member_client.post(rename_url(passkey), {"name": "  새   이름 "})

    assert response.status_code == 302 and response["Location"] == "/account"
    passkey.refresh_from_db()
    assert passkey.name == "새 이름"
    event = AuditEvent.objects.get(kind=audit.PASSKEY_RENAMED)
    assert event.detail == {"passkey_id": passkey.pk} and event.actor == member.username
    page = member_client.get("/account").content.decode()
    assert "새 이름" in page


def test_the_owner_renames_a_passkey(logged_in_client: Client, owner: User) -> None:
    passkey = make_passkey(owner)

    logged_in_client.post(rename_url(passkey), {"name": "열쇠"})

    passkey.refresh_from_db()
    assert passkey.name == "열쇠"


@pytest.mark.parametrize("name", ["", "   ", "가" * 51])
def test_a_bad_new_name_changes_nothing(member_client: Client, member: User, name: str) -> None:
    passkey = make_passkey(member)

    response = member_client.post(rename_url(passkey), {"name": name})

    passkey.refresh_from_db()
    assert passkey.name == NAME
    assert response.status_code == 400
    assert (
        "이름을 입력하세요." if not name.strip() else "1자 이상 50자 이하"
    ) in response.content.decode()
    assert not AuditEvent.objects.filter(kind=audit.PASSKEY_RENAMED).exists()


def test_the_same_name_again_is_not_audited(member_client: Client, member: User) -> None:
    passkey = make_passkey(member)

    member_client.post(rename_url(passkey), {"name": NAME})

    assert not AuditEvent.objects.filter(kind=audit.PASSKEY_RENAMED).exists()


# --- removing --------------------------------------------------------------------------------


def test_a_member_removes_a_passkey_and_the_credential_no_longer_signs_in(
    member_client: Client,
    member: User,
    fake_authenticator: FakeAuthenticator,
) -> None:
    assert add_passkey(member_client, fake_authenticator).status_code == 200
    passkey = Passkey.objects.get()

    response = member_client.post(remove_url(passkey))

    assert response.status_code == 302 and response["Location"] == "/account"
    assert not Passkey.objects.exists()
    event = AuditEvent.objects.get(kind=audit.PASSKEY_REMOVED)
    assert event.detail == {"passkey_id": passkey.pk} and event.actor == member.username
    assert NAME not in str(event.detail)
    assert "등록된 패스키가 없습니다." in member_client.get("/account").content.decode()

    member_client.post("/logout")
    browser = use_https(Client())
    refused = sign_in(browser, fake_authenticator)
    assert refused.status_code == 400
    assert AuditEvent.objects.filter(kind=audit.LOGIN_PASSKEY_FAILED).exists()


def test_the_owner_removes_a_passkey(logged_in_client: Client, owner: User) -> None:
    passkey = make_passkey(owner)

    logged_in_client.post(remove_url(passkey))

    assert not Passkey.objects.exists()
    assert AuditEvent.objects.filter(kind=audit.PASSKEY_REMOVED).count() == 1


def test_removing_needs_a_post(member_client: Client, member: User) -> None:
    passkey = make_passkey(member)

    assert member_client.get(remove_url(passkey)).status_code == 405
    assert member_client.get(rename_url(passkey)).status_code == 405
    assert Passkey.objects.filter(pk=passkey.pk).exists()


def test_someone_elses_passkey_is_a_404_for_rename_and_remove(
    member_client: Client, member: User
) -> None:
    other = make_member("kakao", "2222", email="other@example.com")
    theirs = make_passkey(other, "남의 것")

    assert member_client.post(rename_url(theirs), {"name": "내 것"}).status_code == 404
    assert member_client.post(remove_url(theirs)).status_code == 404
    assert member_client.post("/account/passkeys/999999/remove").status_code == 404

    theirs.refresh_from_db()
    assert theirs.name == "남의 것"
    assert not AuditEvent.objects.filter(
        kind__in=[audit.PASSKEY_RENAMED, audit.PASSKEY_REMOVED]
    ).exists()


def test_managing_passkeys_needs_a_signed_in_account(client: Client, member: User) -> None:
    passkey = make_passkey(member)

    assert client.post(rename_url(passkey), {"name": "x"}).status_code == 302
    assert client.post(remove_url(passkey)).status_code == 302

    passkey.refresh_from_db()
    assert passkey.name == NAME


# --- the owner's step-up ---------------------------------------------------------------------


def test_the_social_session_of_the_owner_must_step_up_to_rename_or_remove(
    social_owner: Client,  # noqa: F811
    owner: User,
) -> None:
    passkey = make_passkey(owner)

    renamed = social_owner.post(rename_url(passkey), {"name": "바뀜"})
    removed = social_owner.post(remove_url(passkey))

    for response in (renamed, removed):
        assert response.status_code == 302 and response["Location"].startswith("/login?")
    passkey.refresh_from_db()
    assert passkey.name == NAME
    assert not AuditEvent.objects.filter(
        kind__in=[audit.PASSKEY_RENAMED, audit.PASSKEY_REMOVED]
    ).exists()


def test_the_owner_in_a_passkey_session_removes_a_passkey_with_no_step_up(
    client: Client, owner: User, fake_authenticator: FakeAuthenticator, logged_in_client: Client
) -> None:
    assert add_passkey(logged_in_client, fake_authenticator).status_code == 200
    logged_in_client.post("/logout")
    assert sign_in(client, fake_authenticator).status_code == 200
    passkey = Passkey.objects.get()

    response = client.post(remove_url(passkey))

    assert response.status_code == 302 and response["Location"] == "/account"
    assert not Passkey.objects.exists()


# --- the limit of 10 -------------------------------------------------------------------------


def test_the_account_page_turns_the_add_button_off_at_ten(
    member_client: Client, member: User
) -> None:
    fill(member, MAX_PASSKEYS - 1)
    page = member_client.get("/account").content.decode()
    assert LIMIT_MESSAGE not in page
    assert '<button type="submit" class="sc-btn sc-btn--secondary" data-passkey-action>' in page

    make_passkey(member, "열 번째")
    page = member_client.get("/account").content.decode()

    assert LIMIT_MESSAGE in page
    assert "data-passkey-action disabled>" in page


def test_starting_an_add_at_ten_is_refused(member_client: Client, member: User) -> None:
    fill(member, MAX_PASSKEYS)

    response = post_json(member_client, REGISTER + "/options", {"name": NAME})

    assert response.status_code == 400 and response.json() == {"error": LIMIT_MESSAGE}
    assert Passkey.objects.filter(user=member).count() == MAX_PASSKEYS


def test_the_ninth_passkey_may_still_be_added(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    fill(member, MAX_PASSKEYS - 1)

    assert add_passkey(member_client, fake_authenticator).status_code == 200
    assert Passkey.objects.filter(user=member).count() == MAX_PASSKEYS


def test_finishing_an_add_at_ten_is_refused_and_nothing_is_saved(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    fill(member, MAX_PASSKEYS - 1)
    started = post_json(member_client, REGISTER + "/options", {"name": NAME})
    assert started.status_code == 200
    credential = fake_authenticator.register(started.json())
    make_passkey(member, "그 사이에 더한 것")  # another tab filled the last place

    done = post_json(member_client, REGISTER, {"credential": credential})

    assert done.status_code == 400 and done.json() == {"error": LIMIT_MESSAGE}
    assert Passkey.objects.filter(user=member).count() == MAX_PASSKEYS
    assert not AuditEvent.objects.filter(kind=audit.PASSKEY_ADDED).exists()


def test_removing_one_makes_room_again(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    fill(member, MAX_PASSKEYS)
    member_client.post(remove_url(Passkey.objects.filter(user=member).order_by("pk")[0]))

    assert add_passkey(member_client, fake_authenticator).status_code == 200
    assert Passkey.objects.filter(user=member).count() == MAX_PASSKEYS


def test_the_limit_is_per_account(member_client: Client, member: User) -> None:
    other = make_member("kakao", "3333", email="o@example.com")
    fill(other, MAX_PASSKEYS)

    response = post_json(member_client, REGISTER + "/options", {"name": NAME})

    assert response.status_code == 200


# --- what the page offers --------------------------------------------------------------------


def test_each_row_has_rename_and_remove_buttons_named_after_the_passkey(
    member_client: Client, member: User
) -> None:
    passkey = make_passkey(member, "내 노트북")

    page = member_client.get("/account").content.decode()

    assert 'aria-label="패스키 「내 노트북」 이름 바꾸기"' in page
    assert 'aria-label="패스키 「내 노트북」 지우기"' in page
    assert f'action="/account/passkeys/{passkey.pk}/rename"' in page
    assert f'action="/account/passkeys/{passkey.pk}/remove"' in page


def test_removing_is_confirmed_inside_the_page_with_a_warning(
    member_client: Client, member: User
) -> None:
    make_passkey(member)

    page = member_client.get("/account").content.decode()

    assert "지우면 이 기기로 로그인할 수 없습니다." in page
    assert "되돌릴 수 없습니다." in page
    assert "confirm(" not in page and "onsubmit" not in page and "onclick" not in page


def test_the_names_in_the_labels_are_escaped(member_client: Client, member: User) -> None:
    make_passkey(member, '"><script>x</script>')

    page = member_client.get("/account").content.decode()

    assert "<script>x</script>" not in page
