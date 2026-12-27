"""Owner login: password → (TOTP setup | TOTP code) → Django login → `next`."""

from urllib.parse import urlencode, urlsplit

from django.conf import settings
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.core.exceptions import SuspiciousOperation
from django.http import HttpRequest, HttpResponse, UnreadablePostError
from django.http.multipartparser import MultiPartParserError
from django.shortcuts import redirect, render
from django.template.loader import render_to_string
from django.utils.safestring import mark_safe
from django.views.decorators.http import require_http_methods, require_POST

from accounts.session import (
    LOGGED_OUT_NOTICE,
    NEXT_KEY,
    OWNER_ENROLLMENT_NOTICE,
    PENDING_APP_KEY,
    PENDING_USER_KEY,
    STEP_UP_WHY,
    add_login_notice,
    allows_get,
    pending_user,
    safe_next,
    same_origin_referer,
    take_login_notices,
)
from accounts.social_views import social_buttons
from core.http import client_ip
from services import audit
from services.login import (
    check_password_step,
    check_totp_enrollment,
    check_totp_step,
    locked_message,
    login_blocked,
    login_failed,
    login_succeeded,
    totp_code_reused,
)
from services.members import account_label, is_member
from services.social import authorize_client, members_may_sign_in
from services.step_up import is_weak_owner_session, mark_strong, passkey_opens_app
from services.totp import enrollment_device, is_enrolled, provisioning_uri, qr_svg, secret_of

BACKEND = "django.contrib.auth.backends.ModelBackend"


def _account_line(user: User) -> dict[str, str]:
    """Who the step-up and OTP screens are asking about: the owner's name (「대표」 when none is
    set) and email. Shown only to the signed-in owner and after the password step."""
    return {"name": user.first_name or "대표", "email": user.email, "username": user.get_username()}


def _finish(request: HttpRequest, user: User, *, enrolled_now: bool = False) -> HttpResponse:
    login_succeeded(user, client_ip(request), enrolled_now=enrolled_now)
    target = request.session.get(NEXT_KEY)
    login(request, user, backend=BACKEND)
    mark_strong(request)  # password + TOTP: the admin and owner-only grants open (#100)
    request.session.pop(PENDING_USER_KEY, None)
    request.session.pop(NEXT_KEY, None)
    request.session.pop(PENDING_APP_KEY, None)
    # A `next` that GET cannot open (`/account/email`, `/logout`) would end on a 405 page:
    # the default page instead, as a social login does (#141, `account_login_next`).
    if not isinstance(target, str) or not allows_get(urlsplit(target).path):
        return redirect("accounts:home")
    return redirect(target)


@require_http_methods(["GET", "POST"])
def login_view(request: HttpRequest) -> HttpResponse:
    next_url = safe_next(request, request.POST.get("next") or request.GET.get("next"))
    app = authorize_client(next_url)  # once: a metadata document URL may be fetched (#152)
    # A social login session of the owner stays here: password + TOTP again (step-up, #100).
    # For an app's `/authorize` the question is the one `/authorize` asks, so the two screens
    # never send each other round (#210).
    step_up = is_weak_owner_session(request, app)
    if request.user.is_authenticated and request.method == "GET" and not step_up:
        return redirect(next_url or "accounts:home")
    error = None
    username = ""
    if request.method == "POST":
        # A step-up asks about the signed-in owner, whatever name the form carries (#216).
        username = request.user.get_username() if step_up else request.POST.get("username", "")
        ip = client_ip(request)
        wait = login_blocked(username, ip)
        user = None if wait else check_password_step(username, request.POST.get("password", ""))
        if user is not None:
            logout(request)  # a fresh session for the new attempt
            request.session[PENDING_USER_KEY] = user.pk
            if next_url:
                request.session[NEXT_KEY] = next_url
            if step_up and app is not None:
                request.session[PENDING_APP_KEY] = app.name
            if is_enrolled(user):
                return redirect("accounts:login_totp")
            return redirect("accounts:totp_setup")
        if not wait:
            wait = login_failed(audit.LOGIN_PASSWORD_FAILED, username, ip, "password")
        error = locked_message(wait) if wait else "아이디 또는 비밀번호가 맞지 않습니다."
    notices = take_login_notices(request)
    why = str(request.POST.get("why") or request.GET.get("why") or "")
    signs_up = members_may_sign_in(app, next_url)
    # The owner sent back to enroll OTP (no app asking): the plain administrator login, with
    # no passkey or social button — either would come straight back here (#217).
    owner_only = OWNER_ENROLLMENT_NOTICE in notices and app is None
    social = [] if step_up or owner_only else social_buttons(next_url, app)
    owner_open = bool(error or username) or not signs_up or OWNER_ENROLLMENT_NOTICE in notices
    # One autofocus: the logout notice when there is one, else the open owner form (#152).
    focus_notice = LOGGED_OUT_NOTICE in notices
    context = {
        "error": error,
        "username": username,
        "next": next_url or "",
        "step_up": step_up,
        # A step-up for an app's `/authorize` offers the passkey only where the app's switch is
        # on; off, a passkey would only come back here (#210).
        "passkey_in_step_up": app is None or passkey_opens_app(app),
        "notices": notices,
        # The reason line of a step-up: only the one known purpose is worded (#217).
        "step_up_why": why if step_up and why == STEP_UP_WHY else "",
        "enrollment_notice": OWNER_ENROLLMENT_NOTICE,
        "enrollment_pending": owner_only,
        "social": social,
        "signs_up": signs_up,
        "app_name": app.name if app is not None else "",
        "app_asks_again": app is not None and not passkey_opens_app(app),
        "account": _account_line(request.user)
        if step_up and isinstance(request.user, User)
        else None,
        # Folded only where an app's member login is the screen (#141).
        "owner_open": owner_open,
        "logged_out_notice": LOGGED_OUT_NOTICE,
        "username_focus": not focus_notice and (not social or owner_open),
    }
    return render(request, "accounts/login.html", context)


@require_http_methods(["GET", "POST"])
def login_totp_view(request: HttpRequest) -> HttpResponse:
    user = pending_user(request)
    if user is None or not is_enrolled(user):
        return redirect("accounts:login")
    error = None
    error_title = "코드가 맞지 않습니다"
    if request.method == "POST":
        username, ip = user.get_username(), client_ip(request)
        code = request.POST.get("code", "")
        wait = login_blocked(username, ip)
        if not wait and check_totp_step(user, code):
            return _finish(request, user)
        reused = not wait and totp_code_reused(user, code)
        if not wait:
            wait = login_failed(audit.LOGIN_TOTP_FAILED, username, ip, "totp")
        if wait:
            error = locked_message(wait)
        elif reused:
            error_title = "이미 쓴 코드입니다"
            error = "이미 쓴 코드입니다. 앱에 다음 코드가 뜨면 넣어 주세요."
        else:
            error = "인증 코드가 맞지 않습니다. 앱에 새로 뜬 코드를 넣어 주세요."
    app_name = request.session.get(PENDING_APP_KEY)
    context = {
        "error": error,
        "error_title": error_title,
        "account": _account_line(user),
        "app_name": app_name if isinstance(app_name, str) else "",
    }
    return render(request, "accounts/login_totp.html", context)


@require_http_methods(["GET", "POST"])
def totp_setup_view(request: HttpRequest) -> HttpResponse:
    user = pending_user(request)
    if user is None or is_enrolled(user):
        return redirect("accounts:login")
    device = enrollment_device(user)
    error = None
    if request.method == "POST":
        username, ip = user.get_username(), client_ip(request)
        wait = login_blocked(username, ip)
        if not wait and check_totp_enrollment(user, request.POST.get("code", "")):
            return _finish(request, user, enrolled_now=True)
        if not wait:
            wait = login_failed(audit.LOGIN_TOTP_FAILED, username, ip, "enrollment")
        error = (
            locked_message(wait)
            if wait
            else "인증 코드가 맞지 않습니다. 시계가 맞는지 확인하고 새 코드를 넣어 주세요."
        )
    uri = provisioning_uri(device)
    context = {
        "error": error,
        "qr_svg": mark_safe(qr_svg(uri)),  # our own generated SVG, no user input
        "secret": secret_of(device),
        "username": user.get_username(),
    }
    return render(request, "accounts/totp_setup.html", context)


@require_POST
def logout_view(request: HttpRequest) -> HttpResponse:
    signed_in = request.user.is_authenticated
    if signed_in:
        audit.record(audit.LOGOUT, actor=request.user.get_username(), ip=client_ip(request))
    logout(request)
    if signed_in:
        add_login_notice(request, LOGGED_OUT_NOTICE)  # logouts land on the login screen (#141)
    target = request.POST.get("next", "")
    # Internal paths only: "/x" yes, "//host" and "/\\host" no.
    if target.startswith("/") and not target.startswith(("//", "/\\")):
        return redirect(target)
    return redirect("accounts:login")


@login_required
def home_view(request: HttpRequest) -> HttpResponse:
    user = request.user
    member = isinstance(user, User) and is_member(user)
    context = {
        "admin_path": "/" + settings.ADMIN_PATH,
        "member": member,
        "who": account_label(user) if member and isinstance(user, User) else "",
    }
    return render(request, "accounts/home.html", context)


def admin_login_redirect(request: HttpRequest) -> HttpResponse:
    """Replaces the Django admin login screen with this service's login. A signed-in member
    is not staff: /login would send it straight back (a redirect loop), so show a 403 page whose
    button ends the member session and goes to /login (#95)."""
    admin_path = "/" + settings.ADMIN_PATH
    if request.user.is_authenticated:
        user = request.user
        if user.is_staff:
            return redirect(admin_path)
        who = account_label(user) if isinstance(user, User) else ""
        context = {"who": who, "relogin_next": "/login?" + urlencode({"next": admin_path})}
        return render(request, "accounts/admin_forbidden.html", context, status=403)
    next_url = safe_next(request, request.GET.get("next")) or admin_path
    return redirect("/login?" + urlencode({"next": next_url}))


def csrf_failure(request: HttpRequest, reason: str = "") -> HttpResponse:
    """`CSRF_FAILURE_VIEW`: a page-expired screen whose retry is a plain GET (#106): the same
    path with its query when that path answers GET (the consent screen keeps its client,
    redirect, scope and state), else the same-origin page that sent the form, else home — the
    admin's first screen for an admin path (#145: its POST-only buttons)."""
    retry = None
    if allows_get(request.path_info):
        retry = safe_next(request, request.get_full_path())
        if retry is not None and not request.META.get("QUERY_STRING"):
            retry = _with_posted_next(request, retry)
    if retry is None:
        retry = same_origin_referer(request)
    if retry is None:
        admin_home = "/" + settings.ADMIN_PATH
        retry = admin_home if request.path_info.startswith(admin_home) else "/"
    return render(request, "accounts/csrf_failed.html", {"retry": retry}, status=403)


def _with_posted_next(request: HttpRequest, path: str) -> str:
    """`path` plus the form's hidden `next` (login, terms) when it is a same-site path; the
    body may be unreadable on a CSRF failure, then the plain path stands (#121)."""
    try:
        posted = request.POST.get("next")
    except SuspiciousOperation, UnreadablePostError, MultiPartParserError, ValueError:
        return path
    next_url = safe_next(request, posted)
    return f"{path}?{urlencode({'next': next_url})}" if next_url else path


def method_not_allowed(request: HttpRequest) -> HttpResponse:
    """The page `accounts.middleware.MethodNotAllowedPageMiddleware` puts in a bare 405 (#106)."""
    return render(request, "accounts/method_not_allowed.html", status=405)


def forbidden(request: HttpRequest, exception: Exception | None = None) -> HttpResponse:
    """`handler403`: no bare "Forbidden" (an owner on a member-only screen, etc.)."""
    return render(request, "accounts/forbidden.html", status=403)


def not_found(request: HttpRequest, exception: Exception | None = None) -> HttpResponse:
    """`handler404` (#107): the service's page instead of Django's unstyled one."""
    return render(request, "accounts/not_found.html", status=404)


def server_error(request: HttpRequest) -> HttpResponse:
    """`handler500` (#107): rendered without the request, so no context processor (session,
    user) touches the database that may be what failed."""
    return HttpResponse(render_to_string("accounts/server_error.html"), status=500)
