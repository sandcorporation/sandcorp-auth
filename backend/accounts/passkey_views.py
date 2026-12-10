"""Passkey endpoints (#210, #211): JSON for `static/passkey.js`. The two sign-in ones are open to
anyone (the screen they belong to is the login), the two registration ones are for the signed-in
account in 「내 계정」. Rules are in `services/passkeys.py`; this module keeps the pending
challenge in the session (taken out the moment it is read, so it is good once) and turns answers
into JSON.
"""

import json
from typing import Any
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from accounts.models import Passkey
from accounts.session import OWNER_ENROLLMENT_NOTICE, STEP_UP_WHY, add_login_notice, safe_next
from accounts.social_views import (
    FOCUS_PASSKEY_TAG,
    RECENT_NEXT_KEY,
    _holder_or_403,
    _StepUp,
    render_account,
)
from core.http import client_ip
from services import passkeys
from services.login import locked_message
from services.members import is_member
from services.step_up import mark_passkey
from services.terms import needs_terms
from services.totp import is_enrolled

BACKEND = "django.contrib.auth.backends.ModelBackend"
LOGIN_PENDING_KEY = "accounts.passkey_login"
REGISTER_PENDING_KEY = "accounts.passkey_register"
# The add failure: the page puts 「추가하지 못했습니다」 above this (`account.html`).
REGISTER_FAILED = "기기 확인이 취소되었거나 시간이 지났습니다. 다시 시도하세요."
NAME_EMPTY = "이름을 입력하세요."
NAME_INVALID = "패스키 이름은 1자 이상 50자 이하로 입력하세요."
LIMIT_MESSAGE = f"패스키는 {passkeys.MAX_PASSKEYS}개까지 등록할 수 있습니다."


def _body(request: HttpRequest) -> dict[str, Any]:
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _error(message: str, status: int = 400) -> JsonResponse:
    return JsonResponse({"error": message}, status=status)


def name_error(raw: str) -> str:
    """What is wrong with a name the service refused: nothing typed, or too long."""
    return NAME_INVALID if raw.strip() else NAME_EMPTY


def _step_up_url() -> str:
    return "/login?" + urlencode({"next": "/account", "why": STEP_UP_WHY})


@never_cache
@require_POST
def login_options(request: HttpRequest) -> JsonResponse:
    options, pending = passkeys.begin_login()
    request.session[LOGIN_PENDING_KEY] = dict(pending)
    return JsonResponse(options)


@never_cache
@require_POST
def login_verify(request: HttpRequest) -> JsonResponse:
    body = _body(request)
    credential = body.get("credential")
    pending = request.session.pop(LOGIN_PENDING_KEY, None)  # one answer per challenge
    ip = client_ip(request)
    if not isinstance(credential, dict):
        credential = {}
    try:
        # A request that already has a signed-in account is a step-up: it confirms that
        # account, it never switches the session to another one.
        verified = passkeys.finish_login(
            pending,
            credential,
            ip=ip,
            only_user_id=request.user.pk if request.user.is_authenticated else None,
        )
    except passkeys.LoginLocked as locked:
        return _error(locked_message(locked.wait), 429)
    except passkeys.PasskeyFailed:
        return _error(passkeys.FAILED_MESSAGE)
    next_url = passkeys.login_next(safe_next(request, body.get("next")) or "")
    user = verified.user
    if not is_member(user) and not is_enrolled(user):
        # The owner before TOTP enrollment: enrolling needs the password. Say so on the login
        # screen instead of signing in and out silently (the same as a social login, #110).
        add_login_notice(request, OWNER_ENROLLMENT_NOTICE)
        return JsonResponse({"redirect": "/login?" + urlencode({"next": next_url})})
    login(request, user, backend=BACKEND)  # also sets last_login, the ID token's auth_time
    mark_passkey(request)  # a passkey stands in for password + TOTP (#210)
    request.session.pop(RECENT_NEXT_KEY, None)
    if needs_terms(user):
        return JsonResponse({"redirect": "/terms?" + urlencode({"next": next_url})})
    return JsonResponse({"redirect": next_url})


@login_required
@never_cache
@require_POST
def register_options(request: HttpRequest) -> JsonResponse:
    try:
        user = _holder_or_403(request)
    except _StepUp:
        return JsonResponse({"redirect": _step_up_url()}, status=403)
    raw = str(_body(request).get("name", ""))
    try:
        options, pending = passkeys.begin_registration(user, raw)
    except passkeys.InvalidName:
        return JsonResponse({"error": name_error(raw), "field": "name"}, status=400)
    except passkeys.PasskeyLimit:
        return _error(LIMIT_MESSAGE)
    request.session[REGISTER_PENDING_KEY] = dict(pending)
    return JsonResponse(options)


@login_required
@never_cache
@require_POST
def register_finish(request: HttpRequest) -> JsonResponse:
    try:
        user = _holder_or_403(request)
    except _StepUp:
        return JsonResponse({"redirect": _step_up_url()}, status=403)
    pending = request.session.pop(REGISTER_PENDING_KEY, None)
    credential = _body(request).get("credential")
    try:
        passkey = passkeys.finish_registration(
            user, pending, credential if isinstance(credential, dict) else {}, ip=client_ip(request)
        )
    except passkeys.PasskeyLimit:
        return _error(LIMIT_MESSAGE)
    except passkeys.PasskeyFailed:
        return _error(REGISTER_FAILED)
    messages.success(request, f"패스키를 추가했습니다: 「{passkey.name}」")
    return JsonResponse({"redirect": "/account"})


def _step_up_redirect() -> HttpResponse:
    return redirect(_step_up_url())


@login_required
@require_POST
def rename(request: HttpRequest, passkey_id: int) -> HttpResponse:
    try:
        user = _holder_or_403(request)
    except _StepUp:
        return _step_up_redirect()
    raw = str(request.POST.get("name", ""))
    try:
        passkey = passkeys.rename(user, passkey_id, raw, ip=client_ip(request))
    except passkeys.InvalidName:
        if not Passkey.objects.filter(pk=passkey_id, user_id=user.pk).exists():
            raise Http404("no such passkey") from None
        # Nothing saved: the page again with that row's form open and the message under it.
        return render_account(
            request,
            user,
            rename_error={"pk": passkey_id, "value": raw, "message": name_error(raw)},
            status=400,
        )
    except passkeys.PasskeyNotFound as error:
        raise Http404("no such passkey") from error
    messages.success(
        request,
        f"이름을 바꿨습니다: 「{passkey.name}」",
        extra_tags=f"{FOCUS_PASSKEY_TAG}{passkey.pk}",
    )
    return redirect("/account")


@login_required
@require_POST
def remove(request: HttpRequest, passkey_id: int) -> HttpResponse:
    try:
        user = _holder_or_403(request)
    except _StepUp:
        return _step_up_redirect()
    try:
        passkey = passkeys.remove(user, passkey_id, ip=client_ip(request))
    except passkeys.PasskeyNotFound as error:
        raise Http404("no such passkey") from error
    messages.success(request, f"패스키를 지웠습니다: 「{passkey.name}」")
    return redirect("/account")
