"""`social.json` against the app's social login callback (#168): `/login/<provider>` and
`/login/<provider>/callback` with the real state / PKCE / id_token checks, providers faked at the
HTTP boundary (`adapters.social_http`) with the vector's tampering (`VectorProviders`).

What is compared: whether the browser ends up signed in and, for a refusal, the class of the
reason (the app says it in its audit event `social.login_failed`, the vector in the kit's words)
and that it is a 400. A success is the app's 302 where the kit answers 200 (JSON). Skipped:
naver (the app has no such provider), an unlinked identity (the app signs a new member up,
ADR 0003) and Google's access token (the app reads only the id_token)."""

import base64
import hashlib
import json
from collections.abc import Mapping
from urllib.parse import urlencode

import jwt
import pytest
from django.test import Client

from accounts.social_views import PENDING_SOCIAL_KEY
from adapters.clock import get_clock
from adapters.http import FetchedDocument, FetchError
from adapters.social_http import set_provider_http
from audit.models import AuditEvent
from services import audit
from services.social_providers import (
    KAKAO_USER_URL,
)
from tests.conftest import GOOGLE_KID, FakeProviders, FrozenClock, make_member
from tests.kit_vectors import Case, cases, check, load
from tests.test_social_login import google_claims, kakao_user, session_user, start

VECTOR = load("social.json")
FIXTURES = VECTOR["fixtures"]
KEYS = {"provider", "as", "tamper"}
KNOWN_TAMPER = {"callback_state", "drop_attempt", "advance", "deny", "drop_code", "replay_code"}
KNOWN_TAMPER |= {"fake", "session_verifier"}
FAKE_KEYS = {
    "token_status",
    "network_down",
    "token_body",
    "id_token",
    "id_token_exp_offset",
    "id_token_alg",
    "userinfo_status",
    "userinfo_body",
}

pytestmark = pytest.mark.django_db

# The app's failure reason → the vector reason class.
EXACT = {
    "state_mismatch": "state",
    "no_pending_login": "state",
    "provider_mismatch": "state",
    "pending_login_expired": "expired",
    "cancelled": "denied",
    "provider_error": "denied",
    "no_code": "exchange",
}


def reason_class(reason: str) -> str:
    if reason in EXACT:
        return EXACT[reason]
    if reason.startswith(("id_token_", "google_no_id_token", "google_jwks")):
        return "token"
    if reason in ("kakao_no_id", "kakao_user_unreachable") or reason.startswith("kakao_user_"):
        return "profile"
    return "exchange"  # token endpoint answers, unreachable, no access token, ...


def s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class VectorProviders(FakeProviders):
    """`FakeProviders` that also checks PKCE at the token endpoint and applies the vector's
    `tamper.fake` options."""

    def __init__(self, fake: Mapping[str, object]) -> None:
        super().__init__()
        unknown = fake.keys() - FAKE_KEYS
        assert not unknown, f"unknown fake option {sorted(unknown)}"
        self.fake = dict(fake)
        self.challenge = ""

    def post_form(self, url: str, data: Mapping[str, str]) -> FetchedDocument:
        if self.fake.get("network_down"):
            raise FetchError("network down")
        if status := self.fake.get("token_status"):
            return self._json({"error": "server_error"}, int(str(status)))
        if self.challenge and s256(data.get("code_verifier", "")) != self.challenge:
            return self._json({"error": "invalid_grant"}, 400)
        answer = super().post_form(url, data)
        overrides = self.fake.get("token_body")
        if isinstance(overrides, dict) and answer.status == 200:
            body = json.loads(answer.body)
            for name, value in overrides.items():
                if value is None:
                    body.pop(name, None)
                else:
                    body[name] = value
            return self._json(body)
        return answer

    def get(self, url: str, *, headers: Mapping[str, str]) -> FetchedDocument:
        if self.fake.get("network_down"):
            raise FetchError("network down")
        if url == KAKAO_USER_URL:
            if status := self.fake.get("userinfo_status"):
                return self._json({"msg": "refused"}, int(str(status)))
            if "userinfo_body" in self.fake:
                return self._json(self.fake["userinfo_body"])
        return super().get(url, headers=headers)


def id_token_for(
    query: dict[str, str], sub: str, fake: Mapping[str, object]
) -> str | dict[str, object]:
    from django.conf import settings

    now = int(get_clock().now().timestamp())
    overrides = dict(fake.get("id_token", {}))  # type: ignore[call-overload]
    base: dict[str, object] = {
        "sub": sub,
        "email": FIXTURES["users"]["kim"]["email"],
        "azp": settings.GOOGLE_CLIENT_ID,
        "exp": now + int(str(fake.get("id_token_exp_offset", 3600))),
    }
    claims = google_claims(query, **{**base, **overrides})
    if fake.get("id_token_alg") == "HS256":
        return jwt.encode(claims, "x" * 32, algorithm="HS256", headers={"kid": GOOGLE_KID})
    return claims


@pytest.mark.parametrize("case", cases(VECTOR, KEYS))
def test_case(case: Case, frozen_clock: FrozenClock) -> None:
    check("social", case["name"], lambda: run(case, frozen_clock))


def run(case: Case, clock: FrozenClock) -> None:
    provider, tamper = case["provider"], case["tamper"]
    assert not (tamper.keys() - KNOWN_TAMPER), tamper
    sub = FIXTURES["subs"][provider][case["as"]]
    for name, linked in FIXTURES["identities"].get(provider, {}).items():
        if provider != "naver":
            make_member(provider, linked, email=FIXTURES["users"][name]["email"], name=name)
    providers = VectorProviders(tamper.get("fake", {}))
    previous = set_provider_http(providers)
    try:
        client = Client()
        query = start(client, provider, "/account")
        providers.challenge = query["code_challenge"]
        if provider == "google":
            providers.google_codes["the-code"] = id_token_for(query, sub, providers.fake)
        else:
            providers.kakao_codes["the-code"] = kakao_user(int(sub))
        params: dict[str, str] = {"state": query["state"], "code": "the-code"}
        if tamper.get("replay_code"):
            other = Client()
            first = start(other, provider, "/account")
            providers.challenge = first["code_challenge"]
            other.get(
                f"/login/{provider}/callback?"
                + urlencode({"state": first["state"], "code": "the-code"})
            )
            providers.challenge = query["code_challenge"]  # the code is spent: the provider refuses
        if "callback_state" in tamper:
            params["state"] = tamper["callback_state"]
        if tamper.get("drop_code"):
            params.pop("code")
        if tamper.get("deny"):
            params = {"state": params["state"], "error": "access_denied"}
        if tamper.get("drop_attempt"):
            session = client.session
            session.pop(PENDING_SOCIAL_KEY)
            session.save()
        if "session_verifier" in tamper:
            session = client.session
            session[PENDING_SOCIAL_KEY]["verifier"] = tamper["session_verifier"]
            session.save()
        clock.advance(tamper.get("advance", 0))
        response = client.get(f"/login/{provider}/callback?" + urlencode(params))
    finally:
        set_provider_http(previous)
    expect = case["expect"]
    signed_in = session_user(client) is not None
    assert signed_in == expect["signed_in"], response.status_code
    if expect["signed_in"]:
        assert response.status_code in (200, 302)
        return
    assert response.status_code == expect["status"], response.content
    event = AuditEvent.objects.filter(kind=audit.SOCIAL_LOGIN_FAILED).order_by("-pk").first()
    assert event is not None
    assert reason_class(str(event.detail["reason"])) == expect["reason"], event.detail
