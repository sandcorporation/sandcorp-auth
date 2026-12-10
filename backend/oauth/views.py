import json
from typing import Final, NotRequired, TypedDict
from urllib.parse import urlencode, urlsplit

from authlib.oauth2 import OAuth2Error
from django.conf import settings
from django.contrib.auth.models import User
from django.db import transaction
from django.db.models import Q
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from adapters.clock import get_clock
from core.http import client_ip
from oauth.grants import SandcorpAuthorizationCodeGrant, live_consent
from oauth.models import Client, Consent, Scope
from oauth.server import SandcorpRevocationEndpoint, authorization_server_metadata, server
from services import audit, throttle
from services.consents import revoke_consent
from services.locks import lock_account
from services.members import MemberTermsPending, is_member
from services.oidc import (
    USERINFO_RESOURCE,
    UserinfoTokenRejected,
    identity_claims,
    verify_userinfo_token,
)
from services.signing import published_jwks
from services.step_up import is_weak_owner_session, member_level, passkey_session


@require_GET
def jwks(request: HttpRequest) -> JsonResponse:
    response = JsonResponse(published_jwks())
    response["Cache-Control"] = "public, max-age=600"
    return response


@require_GET
def authorization_server_metadata_view(request: HttpRequest) -> JsonResponse:
    response = JsonResponse(authorization_server_metadata())
    response["Cache-Control"] = "public, max-age=3600"
    return response


@csrf_exempt
@require_http_methods(["GET", "POST"])
def userinfo(request: HttpRequest) -> HttpResponse:
    """OpenID Connect UserInfo (Core 5.3): the owner's claims for the scopes of a bearer access
    token issued for the login info resource. Any other token gets 401 (RFC 6750 3.1)."""
    scheme, _, raw = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not raw.strip():
        return _bearer_challenge(None)
    try:
        grant = verify_userinfo_token(raw.strip())
    except UserinfoTokenRejected:
        return _bearer_challenge("invalid_token")
    response = JsonResponse(dict(identity_claims(grant.user, grant.scopes)))
    response["Cache-Control"] = "no-store"
    return response


def _bearer_challenge(error: str | None) -> HttpResponse:
    realm = urlsplit(settings.SITE_URL).hostname or "sandcorp-auth"
    challenge = f'Bearer realm="{realm}"'
    if error is not None:
        challenge += f', error="{error}"'
    response = JsonResponse({"error": error or "invalid_request"}, status=401)
    response["WWW-Authenticate"] = challenge
    response["Cache-Control"] = "no-store"
    return response


@csrf_exempt
@require_POST
def register(request: HttpRequest) -> HttpResponse:
    """Dynamic Client Registration (RFC 7591). Every request counts toward the per-IP limit."""
    ip = client_ip(request)
    blocked = throttle.check("register", f"ip:{ip}")
    if not blocked.allowed:
        limited = JsonResponse({"error": "too_many_requests"}, status=429)
        limited["Retry-After"] = str(blocked.retry_after)
        return limited
    throttle.hit("register", f"ip:{ip}")
    response: HttpResponse = server.create_endpoint_response("client_registration", request)
    if response.status_code == 201:
        client_id = str(json.loads(response.content)["client_id"])
        audit.record(audit.CLIENT_REGISTERED, client_id=client_id, ip=ip, detail={"via": "dcr"})
    response["Cache-Control"] = "no-store"
    return response


@csrf_exempt
@require_POST
def token(request: HttpRequest) -> HttpResponse:
    """The token endpoint (RFC 6749 3.2): authlib runs the grant (`authorization_code`,
    `refresh_token`). Every request counts toward the per-IP limit. Neither tokens nor errors
    may be cached."""
    limited = _token_limit(request)
    if limited is not None:
        return limited
    response: HttpResponse = server.create_token_response(request)
    return _no_store(response)


@csrf_exempt
@require_POST
def revoke(request: HttpRequest) -> HttpResponse:
    """Token revocation (RFC 7009), limited together with the token endpoint per IP."""
    limited = _token_limit(request)
    if limited is not None:
        return limited
    response: HttpResponse = server.create_endpoint_response(
        SandcorpRevocationEndpoint.ENDPOINT_NAME, request
    )
    return _no_store(response)


def _token_limit(request: HttpRequest) -> HttpResponse | None:
    """Count the request toward the per-IP `token` limit; the 429 response if it is over."""
    ip = client_ip(request)
    blocked = throttle.check("token", f"ip:{ip}")
    if not blocked.allowed:
        limited = JsonResponse({"error": "too_many_requests"}, status=429)
        limited["Retry-After"] = str(blocked.retry_after)
        return _no_store(limited)
    throttle.hit("token", f"ip:{ip}")
    return None


@require_http_methods(["GET", "POST"])
def authorize(request: HttpRequest) -> HttpResponse:
    """The authorization endpoint (RFC 6749 4.1 with PKCE S256 and RFC 8707 `resource`).

    GET validates the request and either issues a code at once (a live consent already covers
    the scopes, and the client is not a login info public client) or shows the consent screen.
    POST is the owner's answer from that screen (`decision=allow|deny`), validated again from
    the same query string.
    """
    user = request.user
    if not isinstance(user, User) or not user.is_authenticated:
        return redirect("/login?" + urlencode({"next": request.get_full_path()}))
    try:
        grant: SandcorpAuthorizationCodeGrant = server.get_consent_grant(request, end_user=user)
    except OAuth2Error as error:
        return _authorization_error(request, error)
    except MemberTermsPending:
        # A member must agree to the current terms first (#37); the screen comes back here.
        return redirect("/terms?" + urlencode({"next": request.get_full_path()}))
    client: Client = grant.request.client
    if is_weak_owner_session(request, client):
        # The owner signed in with a social login (#100): only what a member could get.
        # Anything more needs password + TOTP first; the login comes back here.
        if not member_level(client, grant.scopes, grant.resource):
            return redirect("/login?" + urlencode({"next": request.get_full_path()}))
        grant.via_social = True
    elif passkey_session(request, client):
        # A passkey session that counts at this app (its switch is on, #212): the code and the
        # refresh tokens remember it, the tokens carry `amr: ["pop"]`.
        grant.via_passkey = True
    consent = live_consent(user, client, grant.resource)
    ip = client_ip(request)
    if request.method == "GET":
        # A login info public client (ADR 0007) is only a program on someone's PC: another
        # program there can send its client_id, so the owner always clicks (RFC 8252 §8.6).
        remembered = consent is not None and consent.covers(grant.scopes)
        if remembered and not client.public_login_info:
            return _issue_code(request, grant, user, ip)
        return _consent_screen(request, grant, consent)

    detail = {"resource": grant.resource.url, "scope": " ".join(grant.scopes)}
    if request.POST.get("decision") != "allow":
        audit.record(
            audit.CONSENT_DENIED,
            actor=user.username,
            client_id=client.client_id,
            ip=ip,
            detail=detail,
        )
        return _no_store(server.create_authorization_response(request, grant=grant))
    if (consent is None or not consent.covers(grant.scopes)) and _grant_consent(user, grant, ip):
        audit.record(
            audit.CONSENT_GRANTED,
            actor=user.username,
            client_id=client.client_id,
            ip=ip,
            detail=detail,
        )
    return _issue_code(request, grant, user, ip)


def _grant_consent(user: User, grant: SandcorpAuthorizationCodeGrant, ip: str) -> bool:
    """Replace the live consent (if any) with one for its scopes plus the requested ones; False
    when the live consent already covers them. The replaced consent is revoked like any consent,
    refresh token families included: the client is getting a code under the new consent right
    now, so it loses nothing it cannot replace."""
    now = get_clock().now()
    scopes = set(grant.scopes)
    with transaction.atomic():
        # The account first (`services.locks`): the new consent's insert takes its row, and a
        # code exchange under `previous` holds it while it waits for `previous` (#151).
        lock_account(user.pk)
        # Read under the lock: a second 「허락」 (a double click, another tab) finds the consent
        # the first one gave and keeps it (#157).
        previous = live_consent(user, grant.request.client, grant.resource)
        if previous is not None and previous.covers(grant.scopes):
            return False
        if previous is not None:
            scopes |= set(previous.scopes)
            revoke_consent(previous, reason="consent_replaced", actor=user.username, ip=ip)
        Consent.objects.create(
            user=user,
            client=grant.request.client,
            resource=grant.resource,
            scopes=sorted(scopes),
            granted_at=now,
        )
    return True


def _issue_code(
    request: HttpRequest, grant: SandcorpAuthorizationCodeGrant, user: User, ip: str
) -> HttpResponse:
    response: HttpResponse = server.create_authorization_response(
        request, grant_user=user, grant=grant
    )
    issued = grant.issued
    if issued is not None:
        audit.record(
            audit.AUTHORIZATION_CODE_ISSUED,
            actor=user.username,
            client_id=issued.client.client_id,
            ip=ip,
            detail={"resource": issued.resource.url, "scope": issued.scope},
        )
    return _no_store(response)


def _consent_screen(
    request: HttpRequest, grant: SandcorpAuthorizationCodeGrant, consent: Consent | None
) -> HttpResponse:
    client: Client = grant.request.client
    granted = set(consent.scopes) if consent is not None else set()
    # Login info scopes asked for with another resource are described by their own resource.
    descriptions = dict(
        Scope.objects.filter(
            Q(resource=grant.resource) | Q(resource__url=USERINFO_RESOURCE),
            name__in=grant.scopes,
        ).values_list("name", "description")
    )
    user = request.user
    member = isinstance(user, User) and is_member(user)
    scopes: list[_ConsentLine] = [
        {"name": name, "description": descriptions[name], "granted": name in granted}
        for name in grant.scopes
    ]
    # What a member's app sees, in plain words ("<app> sees your email and name").
    shares = [
        label
        for scope, label in (("email", "이메일"), ("profile", "이름"))
        if scope in grant.scopes
    ]
    if member:
        assert isinstance(user, User)
        account_label = user.first_name or user.email or "Sandcorp 계정"
        scopes = sorted((_member_line(line, client, user) for line in scopes), key=_member_order)
    else:
        account_label = user.get_username()
    context = {
        "account_label": account_label,
        "client_name": client.name,
        "client_id": client.client_id
        if client.registered_via == Client.Via.CIMD and not member
        else "",
        "is_member": member,
        "shares": shares,
        "resource": grant.resource,
        "scopes": scopes,
        "redirect_host": urlsplit(grant.redirect_uri).netloc,
        "action": request.get_full_path(),
    }
    return _no_store(render(request, "oauth/consent.html", context))


class _ConsentLine(TypedDict):
    name: str
    description: str
    granted: bool
    value: NotRequired[str]  # a member's own value that goes to the app (or 「없음」)
    tip: NotRequired[str]


# A member's consent lines: one thing that goes to the app per line, login info in this order.
_MEMBER_ORDER: Final = ("login", "openid", "profile", "email")


def _member_line(line: _ConsentLine, client: Client, user: User) -> _ConsentLine:
    match line["name"]:
        case "login":
            # The stored text is the owner-facing one; a member just signs in to the app.
            return {**line, "description": f"{client.name}에 로그인"}
        case "openid":
            return {**line, "description": "이 앱에서 나를 알아보는 번호", "tip": "계정 식별자"}
        case "profile":
            return {**line, "description": "이름", "value": user.get_full_name() or "없음"}
        case "email":
            return {**line, "description": "이메일", "value": user.email or "없음"}
    return line


def _member_order(line: _ConsentLine) -> int:
    name = line["name"]
    return _MEMBER_ORDER.index(name) if name in _MEMBER_ORDER else len(_MEMBER_ORDER)


def _authorization_error(request: HttpRequest, error: OAuth2Error) -> HttpResponse:
    """RFC 6749 4.1.2.1: back to the client with `error=` once the client and redirect URI are
    known to be good; otherwise an error page here, never a redirect."""
    if error.redirect_uri:
        oauth_request = server.create_oauth2_request(request)
        return _no_store(server.handle_error_response(oauth_request, error))
    context = {"error": error.error, "description": error.description or ""}
    return _no_store(render(request, "oauth/authorize_error.html", context, status=400))


def _no_store(response: HttpResponse) -> HttpResponse:
    _add_basic_realm(response)
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


def _add_basic_realm(response: HttpResponse) -> None:
    """authlib's 401 `invalid_client` challenge is `Basic error=..., error_description=...`
    without the `realm` that RFC 7617 makes required; put this service's host in it."""
    challenge = response.get("WWW-Authenticate", "")
    if challenge.startswith("Basic ") and "realm=" not in challenge:
        realm = urlsplit(settings.SITE_URL).hostname or "sandcorp-auth"
        response["WWW-Authenticate"] = f'Basic realm="{realm}", ' + challenge.removeprefix("Basic ")
