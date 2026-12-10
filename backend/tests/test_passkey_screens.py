"""The passkey screens against the design (#217, spec #210 「화면」, acceptance 15·16): the list
rows, the name rules, the notices, the confirm text, what stays hidden for a browser without
passkeys, the admin-login `<details>`, the step-up reason and the OTP-first notice. Focus moves
are the static script's; the server tests pin the hooks it uses (`tests/test_passkey_screens.py`
checks them against the file) and the browser run is recorded in the ticket."""

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from django.contrib.auth.models import User
from django.test import Client

from accounts.models import Passkey
from accounts.session import OWNER_ENROLLMENT_NOTICE
from audit.models import AuditEvent
from oauth.models import Client as OAuthClient
from services import audit
from services.owner import reset_owner_totp
from services.passkeys import MAX_PASSKEYS
from tests.conftest import use_https
from tests.fake_authenticator import FakeAuthenticator
from tests.test_owner_social import members_app, social_owner  # noqa: F401  (fixtures)
from tests.test_passkey_manage import fill, make_passkey, remove_url, rename_url
from tests.test_passkeys import (
    NAME,
    REGISTER,
    add_passkey,
    owner_passkey,  # noqa: F401  (fixture)
    post_json,
    sign_in,
)

pytestmark = pytest.mark.django_db

STATIC = Path(__file__).resolve().parent.parent / "static"
EMPTY_NAME = "이름을 입력하세요."
TOO_LONG = "패스키 이름은 1자 이상 50자 이하로 입력하세요."
ADD_FAILED_BODY = "기기 확인이 취소되었거나 시간이 지났습니다. 다시 시도하세요."
LIMIT = "패스키는 10개까지 등록할 수 있습니다."
CONFIRM = "지우면 이 기기로 로그인할 수 없습니다. 되돌릴 수 없습니다."


def account_page(client: Client) -> str:
    response = client.get("/account")
    assert response.status_code == 200
    return response.content.decode()


def row_html(page: str, passkey: Passkey) -> str:
    found = re.search(rf'<li data-passkey="{passkey.pk}">.*?</li>', page, re.S)
    assert found, "no row for the passkey"
    return found.group(0)


def text_of(html: str) -> str:
    return " ".join(re.sub(r"<[^>]+>", " ", html).split())


# --- the list rows ----------------------------------------------------------------------------


def test_a_synced_passkey_gets_the_tag_and_a_device_bound_one_does_not(
    member_client: Client, member: User
) -> None:
    synced = make_passkey(member, "내 아이폰")
    bound = make_passkey(member, "보안 키")
    Passkey.objects.filter(pk=synced.pk).update(backed_up=True)

    page = account_page(member_client)

    assert '<span class="sc-badge sc-badge--neutral">동기화</span>' in row_html(page, synced)
    assert "동기화" not in row_html(page, bound)


def test_a_passkey_never_used_says_so_and_a_used_one_says_when(
    member_client: Client, member: User
) -> None:
    fresh = make_passkey(member, "새 기기")
    used = make_passkey(member, "쓰던 기기")
    Passkey.objects.filter(pk=used.pk).update(last_used_at=datetime(2026, 3, 4, tzinfo=UTC))

    page = account_page(member_client)

    assert "아직 안 씀" in row_html(page, fresh)
    assert "마지막 사용" not in row_html(page, fresh)
    assert "마지막 사용 2026-03-04" in text_of(row_html(page, used))
    assert "아직 안 씀" not in row_html(page, used)
    assert "등록 2026-01-01" in text_of(row_html(page, used))


def test_the_section_head_counts_the_passkeys_out_of_ten(
    member_client: Client, member: User
) -> None:
    fill(member, 3)

    page = account_page(member_client)

    assert '<span aria-hidden="true">3 / 10</span>' in page
    assert "패스키 3개, 최대 10개" in page


def test_the_empty_state_keeps_its_text_and_the_add_form_is_there(
    member_client: Client,
) -> None:
    page = account_page(member_client)

    assert '<p class="auth-meta-text">등록된 패스키가 없습니다.</p>' in page
    assert "새 패스키 이름" in page and "패스키 추가" in page
    assert 'placeholder="예: 내 아이폰"' in page


# --- the name is required, in the add and in the rename --------------------------------------


@pytest.mark.parametrize("name", ["", "   ", "\t \n"])
def test_a_blank_name_is_not_added(member_client: Client, member: User, name: str) -> None:
    response = post_json(member_client, REGISTER + "/options", {"name": name})

    assert response.status_code == 400
    assert response.json() == {"error": EMPTY_NAME, "field": "name"}
    assert not Passkey.objects.exists()


def test_a_name_over_fifty_is_not_added_and_fifty_trimmed_is(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    too_long = post_json(member_client, REGISTER + "/options", {"name": "가" * 51})
    assert too_long.status_code == 400
    assert too_long.json() == {"error": TOO_LONG, "field": "name"}

    done = add_passkey(member_client, fake_authenticator, "  " + "가" * 50 + "  ")
    assert done.status_code == 200
    assert Passkey.objects.get().name == "가" * 50


@pytest.mark.parametrize("name", ["", "   "])
def test_a_blank_rename_saves_nothing_and_reopens_the_form_with_the_message(
    member_client: Client, member: User, name: str
) -> None:
    passkey = make_passkey(member)
    other = make_passkey(member, "다른 기기")

    response = member_client.post(rename_url(passkey), {"name": name})

    assert response.status_code == 400
    page = response.content.decode()
    passkey.refresh_from_db()
    assert passkey.name == NAME
    assert not AuditEvent.objects.filter(kind=audit.PASSKEY_RENAMED).exists()
    row = row_html(page, passkey)
    error = f'<p class="sc-field-error" id="pk-name-{passkey.pk}-error" data-name-error>'
    assert error + EMPTY_NAME + "</p>" in row
    assert 'aria-invalid="true"' in row and "autofocus" in row
    form = re.search(r"<form[^>]*data-passkey-rename-form[^>]*>", row)
    assert form and " hidden" not in form.group(0)  # the form is open
    assert "data-passkey-rename-form" in row_html(page, other)
    other_form = re.search(r"<form[^>]*data-passkey-rename-form[^>]*>", row_html(page, other))
    assert other_form and " hidden" in other_form.group(0)  # the other rows stay closed


def test_a_rename_over_fifty_says_the_length_rule(member_client: Client, member: User) -> None:
    passkey = make_passkey(member)

    response = member_client.post(rename_url(passkey), {"name": "가" * 51})

    assert response.status_code == 400 and TOO_LONG in response.content.decode()
    passkey.refresh_from_db()
    assert passkey.name == NAME


def test_a_blank_rename_of_someone_elses_passkey_is_still_a_404(
    member_client: Client,
) -> None:
    from tests.conftest import make_member

    other = make_passkey(make_member("kakao", "7777", email="o@example.com"))

    assert member_client.post(rename_url(other), {"name": ""}).status_code == 404


def test_a_rename_is_trimmed_and_fifty_is_the_limit(member_client: Client, member: User) -> None:
    passkey = make_passkey(member)

    member_client.post(rename_url(passkey), {"name": "  " + "나" * 50 + " "})

    passkey.refresh_from_db()
    assert passkey.name == "나" * 50


# --- the notices ------------------------------------------------------------------------------


def alert_html(page: str) -> str:
    found = re.search(r'<div class="sc-alert[^"]*auth-alert"[^>]*>.*?</div>', page, re.S)
    assert found, "no notice"
    return found.group(0)


def test_adding_says_which_passkey_was_added_and_the_notice_takes_the_focus(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    assert add_passkey(member_client, fake_authenticator, "내 맥북").status_code == 200

    notice = alert_html(account_page(member_client))

    assert "패스키를 추가했습니다: 「내 맥북」" in notice
    assert "autofocus" in notice and 'role="status"' in notice


def test_renaming_says_the_new_name_and_hands_the_focus_to_that_rows_button(
    member_client: Client, member: User
) -> None:
    passkey = make_passkey(member)
    member_client.post(rename_url(passkey), {"name": "업무 노트북"})

    page = account_page(member_client)
    notice = alert_html(page)

    assert "이름을 바꿨습니다: 「업무 노트북」" in notice
    assert f'data-focus-passkey="{passkey.pk}"' in notice
    assert "autofocus" not in notice  # the script focuses the row's 「이름 바꾸기」 instead


def test_removing_says_which_passkey_went_and_the_notice_takes_the_focus(
    member_client: Client, member: User
) -> None:
    passkey = make_passkey(member, "보안 키")
    member_client.post(remove_url(passkey))

    notice = alert_html(account_page(member_client))

    assert "패스키를 지웠습니다: 「보안 키」" in notice
    assert "autofocus" in notice and "data-focus-passkey" not in notice


def test_the_notice_with_a_hostile_name_is_escaped(member_client: Client, member: User) -> None:
    passkey = make_passkey(member)
    member_client.post(rename_url(passkey), {"name": "<b>x</b>"})

    page = account_page(member_client)

    assert "<b>x</b>" not in page and "&lt;b&gt;x&lt;/b&gt;" in page


def test_the_add_failure_wording_is_in_the_page_and_the_server_says_the_same(
    member_client: Client, member: User
) -> None:
    page = account_page(member_client)
    assert f'data-failed="{ADD_FAILED_BODY}"' in page
    assert '<span class="sc-alert-title">추가하지 못했습니다</span>' in page
    alert = re.search(r"<div[^>]*data-passkey-alert[^>]*>", page)
    assert alert and " hidden" in alert.group(0) and 'role="alert"' in alert.group(0)

    started = post_json(member_client, REGISTER + "/options", {"name": NAME})
    assert started.status_code == 200
    failed = post_json(member_client, REGISTER, {"credential": {}})
    assert failed.status_code == 400 and failed.json() == {"error": ADD_FAILED_BODY}


def test_ten_passkeys_turn_the_add_button_off_and_say_why_at_the_start_and_the_end(
    member_client: Client, member: User, fake_authenticator: FakeAuthenticator
) -> None:
    fill(member, MAX_PASSKEYS)

    page = account_page(member_client)
    button = re.search(r"<button[^>]*data-passkey-action[^>]*>", page)
    assert button and " disabled" in button.group(0)
    assert f'<div class="sc-alert auth-alert" role="note">{LIMIT}</div>' in page
    assert 'name="name" value="" maxlength="50" autocomplete="off" placeholder' not in page

    started = post_json(member_client, REGISTER + "/options", {"name": NAME})
    assert started.status_code == 400 and started.json() == {"error": LIMIT}
    assert Passkey.objects.filter(user=member).count() == MAX_PASSKEYS

    # The end of an add that started below ten says the same when the tenth came meanwhile.
    Passkey.objects.filter(user=member).first().delete()  # type: ignore[union-attr]
    begun = post_json(member_client, REGISTER + "/options", {"name": NAME})
    assert begun.status_code == 200
    credential = fake_authenticator.register(begun.json())
    make_passkey(member, "그 사이에 생김")
    ended = post_json(member_client, REGISTER, {"credential": credential})
    assert ended.status_code == 400 and ended.json() == {"error": LIMIT}
    assert Passkey.objects.filter(user=member).count() == MAX_PASSKEYS


# --- removing and renaming in the page --------------------------------------------------------


def test_the_remove_confirm_names_the_passkey_and_carries_the_warning(
    member_client: Client, member: User
) -> None:
    passkey = make_passkey(member, "내 아이폰")

    row = row_html(account_page(member_client), passkey)

    assert "패스키 지우기: 「내 아이폰」" in text_of(row)
    assert CONFIRM in text_of(row)
    box = re.search(r'<div[^>]*role="group"[^>]*data-passkey-confirm[^>]*>', row)
    assert box and " hidden" in box.group(0)  # closed until the button opens it
    assert re.search(r"<button[^>]*sc-btn--danger[^>]*>지우기</button>", row)
    assert "data-passkey-cancel" in row
    assert f'action="/account/passkeys/{passkey.pk}/remove"' in row


def test_the_rows_start_with_their_forms_closed_and_the_buttons_named_after_the_passkey(
    member_client: Client, member: User
) -> None:
    passkey = make_passkey(member, "내 노트북")

    row = row_html(account_page(member_client), passkey)

    assert 'aria-label="패스키 「내 노트북」 이름 바꾸기"' in row
    assert 'aria-label="패스키 「내 노트북」 지우기"' in row
    assert re.search(r"<form[^>]*data-passkey-rename-form[^>]* hidden", row)
    assert "sc-btn--sm" not in row  # the small button is 36px (#143)


def test_a_browser_without_passkeys_loses_only_the_add_form(
    member_client: Client, member: User
) -> None:
    passkey = make_passkey(member)

    page = account_page(member_client)

    # What the script reveals is the add form alone; the unsupported note is its own element.
    hidden_ui = re.findall(r"<[^>]*data-passkey-ui[^>]*>", page)
    assert hidden_ui and all(" hidden" in tag for tag in hidden_ui)
    add_form = re.search(r"<form[^>]*data-passkey-form.*?</form>", page, re.S)
    assert add_form and "data-passkey-ui" in add_form.group(0)
    assert "data-passkey-rename" not in add_form.group(0)
    assert "data-passkey-ui" not in row_html(page, passkey)
    note = re.search(r"<div[^>]*data-passkey-unsupported[^>]*>[^<]*</div>", page)
    assert note and " hidden" in note.group(0) and 'role="note"' in note.group(0)
    assert "이 브라우저에서는 패스키를 쓸 수 없습니다." in note.group(0)


def test_the_page_uses_no_inline_script_and_no_inline_handlers(
    member_client: Client, member: User
) -> None:
    make_passkey(member)

    page = account_page(member_client)

    assert not re.search(r"<script(?![^>]*\bsrc=)", page)
    assert not re.search(r"\son(click|submit|change)=", page)
    assert '<script src="/static/passkey.js" defer></script>' in page


def test_the_script_looks_for_the_hooks_the_page_has_and_moves_the_focus() -> None:
    script = (STATIC / "passkey.js").read_text(encoding="utf-8")
    templates = Path(__file__).resolve().parent.parent / "accounts/templates/accounts"
    template = "".join(p.read_text(encoding="utf-8") for p in templates.glob("*.html"))
    hooks = set(re.findall(r"\[(data-[a-z-]+)(?:[=\]])", script))
    assert {"data-passkey-rename", "data-passkey-delete", "data-passkey-cancel"} <= hooks
    for hook in hooks:
        assert hook in template or hook.startswith("data-passkey-login"), hook
    assert script.count(".focus(") >= 5
    assert 'removeAttribute("open")' not in script and ".open = false" not in script


def test_opening_the_rename_field_selects_the_whole_old_name() -> None:
    script = (STATIC / "passkey.js").read_text(encoding="utf-8")
    opened = re.search(
        r'renameButton\.addEventListener\("click", function \(\) \{(.*?)\n    \}\);', script, re.S
    )
    assert opened
    body = opened.group(1)
    # Focus first, then select it all, so typing replaces the old name instead of being put in front.
    assert "open(renameForm, renameButton, input);" in body
    assert body.index("open(renameForm, renameButton, input);") < body.index("input.select();")
    # The delete box does not get a selection (the focus rules of #217 stay as they are).
    assert script.count(".select(") == 1


# --- the login screens ------------------------------------------------------------------------


def test_the_admin_login_details_holds_its_own_passkey_failure_alert(client: Client) -> None:
    page = client.get("/login").content.decode()

    details = re.search(
        r'<details class="auth-details" data-slot="owner-login"[^>]*>.*?</details>', page, re.S
    )
    assert details
    block = details.group(0)
    assert "data-passkey-login" in block and "data-passkey-alert" in block
    assert 'data-failed="패스키를 확인하지 못했습니다. 다시 시도하세요."' in block
    assert "로그인하지 못했습니다" in block
    # Nothing the script does closes it again (it only fills the alert inside).
    script = (STATIC / "passkey.js").read_text(encoding="utf-8")
    assert "details" not in script


def test_the_otp_first_notice_and_the_password_form_after_a_passkey_without_otp(
    client: Client,
    owner_passkey: Passkey,  # noqa: F811
    fake_authenticator: FakeAuthenticator,
) -> None:
    reset_owner_totp()
    done = sign_in(client, fake_authenticator)
    assert done.status_code == 200

    page = client.get(done.json()["redirect"]).content.decode()

    assert '<span class="sc-alert-title">OTP를 먼저 등록하세요</span>' in page
    assert OWNER_ENROLLMENT_NOTICE in page
    assert 'name="username"' in page and 'name="password"' in page
    assert "data-passkey-login" not in page  # a passkey would only come back here
    assert "<h1>관리자 로그인</h1>" in page


def test_the_step_up_after_changing_passkeys_says_why(
    social_owner: Client,  # noqa: F811
    owner: User,
) -> None:
    passkey = make_passkey(owner)

    for response in (
        social_owner.post(rename_url(passkey), {"name": "바뀜"}),
        social_owner.post(remove_url(passkey)),
    ):
        assert response.status_code == 302
        page = social_owner.get(response["Location"]).content.decode()
        assert "패스키를 바꾸려면 한 번 더 확인합니다." in page
        # The wrong password keeps the reason on the screen.
        again = social_owner.post(
            "/login", {"password": "wrong", "next": "/account", "why": "passkey"}
        )
        assert "패스키를 바꾸려면 한 번 더 확인합니다." in again.content.decode()


def test_the_step_up_without_a_known_purpose_keeps_the_plain_line(
    social_owner: Client,  # noqa: F811
) -> None:
    page = social_owner.get("/login", {"next": "/account"}).content.decode()
    assert "한 번 더 확인합니다." in page
    assert "패스키를 바꾸려면" not in page
    unknown = social_owner.get("/login", {"next": "/account", "why": "<x>"}).content.decode()
    assert "패스키를 바꾸려면" not in unknown and "<x>" not in unknown


def test_the_step_up_for_a_switched_off_app_gives_the_apps_reason(
    social_owner: Client,  # noqa: F811
    members_app: OAuthClient,  # noqa: F811
) -> None:
    from tests.test_owner_social import member_level_url
    from tests.test_passkey_step_up import switch

    switch(members_app, False)
    use_https(social_owner)
    page = social_owner.get(
        "/login", {"next": member_level_url(members_app, scope="admin")}
    ).content.decode()
    assert f"{members_app.name} 앱은 비밀번호와 OTP를 한 번 더 확인합니다." in page
    assert "패스키를 바꾸려면" not in page


# --- review fixes (#218) -------------------------------------------------------------------------


def test_the_step_up_for_an_app_with_the_switch_on_offers_the_passkey_and_the_plain_line(
    social_owner: Client,  # noqa: F811
    members_app: OAuthClient,  # noqa: F811
) -> None:
    from tests.test_owner_social import member_level_url

    use_https(social_owner)
    page = social_owner.get(
        "/login", {"next": member_level_url(members_app, scope="admin")}
    ).content.decode()
    assert "<span>패스키로 확인</span>" in page
    assert "앱은 비밀번호와 OTP를 한 번 더 확인합니다." not in page
    assert "한 번 더 확인합니다." in page


def test_the_login_screen_says_a_passkey_is_unavailable_once(client: Client) -> None:
    page = client.get("/login").content.decode()
    assert page.count("이 브라우저에서는 패스키를 쓸 수 없습니다.") == 1
    folded = re.search(r"<details.*?</details>", page, re.S)
    assert folded and "data-passkey-unsupported" not in folded.group(0)
    assert page.count("data-passkey-unsupported") == 1
