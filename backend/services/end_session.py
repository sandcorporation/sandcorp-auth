"""OIDC RP-Initiated Logout 1.0 (#225): who asks, to which app, and where to send the browser.

Only the browser session of this server ends; consents, refresh tokens and other apps' sessions
stay (ADR 0008). The `id_token_hint` is a personal token, so nothing here logs it or puts it in
an audit record.

What a hint may be: an ID token this server signed with a key it still publishes, issuer ours,
`aud` a single client id, no `scope` (an access token is no hint). Expiry is the one thing
overlooked — the user may have been away from the app for days. A hint that fails any of it is
not an error: it is as good as none and the person is asked (`Plan.ask`).
"""

from dataclasses import dataclass
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from django.conf import settings

from oauth.models import Client
from services.signing import ALGORITHM, published_jwks

MAX_HINT_LENGTH = 4096
MAX_STATE_LENGTH = 1024


@dataclass(frozen=True)
class Hint:
    sub: str
    aud: str


def read_hint(raw: str) -> Hint | None:
    """The claims of a trustworthy hint, else None (see the module docstring)."""
    if not raw or len(raw) > MAX_HINT_LENGTH:
        return None
    try:
        header = jwt.get_unverified_header(raw)
        kid = header.get("kid")
        if header.get("alg") != ALGORITHM or not isinstance(kid, str):
            return None
        key = next((jwk for jwk in published_jwks()["keys"] if jwk["kid"] == kid), None)
        if key is None or key["kty"] != "OKP":  # RS256 keys sign machine tokens only (#223)
            return None
        claims: dict[str, object] = jwt.decode(
            raw,
            Ed25519PublicKey.from_public_bytes(jwt.utils.base64url_decode(key["x"])),
            algorithms=[ALGORITHM],
            issuer=settings.SITE_URL,
            options={
                "require": ["iss", "sub", "aud", "exp", "iat", "auth_time"],
                "verify_exp": False,  # the one leniency: an old ID token still names the person
                "verify_aud": False,  # checked below against the app the request names
            },
        )
    except jwt.InvalidTokenError, ValueError:
        return None
    sub, aud = claims["sub"], claims["aud"]
    if not isinstance(sub, str) or not sub or not isinstance(aud, str) or not aud:
        return None
    if "scope" in claims:  # an access token is not an ID token
        return None
    return Hint(sub=sub, aud=aud)


def find_active_client(client_id: str) -> Client | None:
    """The active client with this id. No CIMD fetch: this endpoint never reaches out."""
    if not client_id or not client_id.isascii() or len(client_id) > 2048:
        return None
    return Client.objects.filter(client_id=client_id, active=True).first()


@dataclass(frozen=True)
class Plan:
    """What to do with one end-session request: the app it concerns (None = no app, or one
    that cannot be trusted), whether the hint already proves who asks, and the app's address."""

    client: Client | None
    proved: bool  # a trustworthy hint whose `sub` is the person on this session


def plan(*, hint_raw: str, client_id: str, subject: str | None) -> Plan:
    """`subject`: the `sub` of the person on this browser's session (signed in, or half-way
    through a password login), None when nobody is identified."""
    hint = read_hint(hint_raw)
    if hint is not None and client_id and hint.aud != client_id:
        # The hint belongs to another app than the one named: neither it nor the address counts.
        return Plan(client=None, proved=False)
    client = find_active_client(client_id or (hint.aud if hint else ""))
    proved = hint is not None and subject is not None and hint.sub == subject
    return Plan(client=client, proved=proved)


def return_address(client: Client | None, requested: str, state: str) -> str | None:
    """`requested` with `state` added, if `client` registered exactly this string; else None."""
    if client is None or not requested or requested not in client.post_logout_redirect_uris:
        return None
    if not state or len(state) > MAX_STATE_LENGTH:
        return requested
    joiner = "" if requested.endswith(("?", "&")) else "&" if "?" in requested else "?"
    return f"{requested}{joiner}{urlencode({'state': state})}"
