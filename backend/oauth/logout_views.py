"""The end-session endpoint (#225, OIDC RP-Initiated Logout 1.0, ADR 0008).

GET and POST both arrive from the app with `id_token_hint`, `client_id`,
`post_logout_redirect_uri`, `state`. The session cookie is SameSite=Lax, so an app's POST comes
without it: it is bounced to the same request as a GET (303), which the browser sends with the
cookie. The confirm screen's POST (field `confirm`) is the one that is CSRF protected, and it
checks the app and the address again from scratch — hidden fields are not trusted."""

from typing import Final
from urllib.parse import urlencode

from django.contrib.auth import logout
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from django.views.decorators.http import require_http_methods

from accounts.session import LOGGED_OUT_NOTICE, add_login_notice, pending_user
from core.http import client_ip
from oauth.models import Client
from services import audit
from services.end_session import find_active_client, plan, return_address

PARAMS: Final = ("id_token_hint", "client_id", "post_logout_redirect_uri", "state")
FLOW_PREFIX: Final = "accounts."  # every half-done login keeps its state under this prefix


@csrf_exempt
@never_cache
@require_http_methods(["GET", "POST"])
def end_session(request: HttpRequest) -> HttpResponse:
    if request.method == "POST":
        if "confirm" in request.POST:
            return _confirmed(request)
        # An app's POST: the same request as a GET, so the session cookie comes along.
        known = {name: request.POST[name] for name in PARAMS if name in request.POST}
        response = redirect(request.path + (f"?{urlencode(known)}" if known else ""))
        response.status_code = 303
        return response
    params = {name: request.GET.get(name, "") for name in PARAMS}
    subject = _subject(request)
    chosen = plan(hint_raw=params["id_token_hint"], client_id=params["client_id"], subject=subject)
    if not _has_session(request):
        return _back(chosen.client, params, signed_in=False)
    if chosen.proved:
        return _end(request, chosen.client, params)
    return _ask(request, chosen.client, params)


@csrf_protect
def _confirmed_inner(request: HttpRequest) -> HttpResponse:
    params = {name: str(request.POST.get(name, "")) for name in PARAMS}
    return _end(request, find_active_client(params["client_id"]), params)


def _confirmed(request: HttpRequest) -> HttpResponse:
    response: HttpResponse = _confirmed_inner(request)
    return response


def _subject(request: HttpRequest) -> str | None:
    """The `sub` of the person on this session: signed in, or past the password step."""
    if request.user.is_authenticated:
        return str(request.user.get_username())
    pending = pending_user(request)
    return pending.get_username() if pending is not None else None


def _has_session(request: HttpRequest) -> bool:
    return request.user.is_authenticated or any(
        key.startswith(FLOW_PREFIX) for key in list(request.session.keys())
    )


def _end(request: HttpRequest, client: Client | None, params: dict[str, str]) -> HttpResponse:
    signed_in = request.user.is_authenticated
    if signed_in:
        audit.record(
            audit.LOGOUT,
            actor=str(request.user.get_username()),
            client_id=client.client_id if client else "",
            ip=client_ip(request),
        )
    logout(request)  # flushes the whole session: a login half-way through goes too
    return _back(client, params, signed_in=signed_in, request=request)


def _back(
    client: Client | None,
    params: dict[str, str],
    *,
    signed_in: bool,
    request: HttpRequest | None = None,
) -> HttpResponse:
    target = return_address(client, params["post_logout_redirect_uri"], params["state"])
    if target is not None:
        return redirect(target)
    if signed_in and request is not None:
        add_login_notice(request, LOGGED_OUT_NOTICE)
    return redirect("accounts:login")


def _ask(request: HttpRequest, client: Client | None, params: dict[str, str]) -> HttpResponse:
    address = return_address(client, params["post_logout_redirect_uri"], "")
    context = {
        "client": client,
        "address": address,
        "state": params["state"] if address else "",
    }
    response = render(request, "oauth/end_session.html", context)
    # The page URL may carry the hint, so no Referer carries its query; `strict-origin` still sends
    # `Origin` with the form (under `no-referrer` it is `null` and CSRF refuses the post).
    response["Referrer-Policy"] = "strict-origin"
    return response
