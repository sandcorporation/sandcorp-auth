"""Access token issuance: signed JWTs, EdDSA unless a resource asks for RS256 for its machine
tokens (docs/resource-server-token-validation.md §2, #223)."""

from collections.abc import Sequence

import jwt
from django.conf import settings

from adapters.clock import get_clock
from services.signing import EDDSA, active_signing_key, random_token


def issue_access_token(
    *,
    sub: str,
    audience: str,
    client_id: str,
    scopes: Sequence[str],
    acct: str | None = None,
    amr: Sequence[str] | None = None,
    algorithm: str = EDDSA,
) -> str:
    """Sign an access token with the active key of `algorithm` (never with another algorithm's:
    raises NoActiveSigningKey if there is none).
    `acct` (the account kind claim, ADR 0003) is given for members and machine clients (#76)
    only: the owner's tokens keep exactly the claims of §2. `amr` (RFC 8176) is given only for
    the owner's social login session (#100): `["fed"]`."""
    key = active_signing_key(algorithm)
    iat = int(get_clock().now().timestamp())
    claims: dict[str, str | int | list[str]] = {
        "iss": settings.SITE_URL,
        "sub": sub,
        "aud": audience,
        "client_id": client_id,
        "scope": " ".join(scopes),
        "iat": iat,
        "exp": iat + int(settings.ACCESS_TOKEN_LIFETIME.total_seconds()),
        "jti": random_token(),
    }
    if acct is not None:
        claims["acct"] = acct
    if amr is not None:
        claims["amr"] = list(amr)
    return jwt.encode(
        claims, key.private_key, algorithm=algorithm, headers={"kid": key.kid, "typ": "JWT"}
    )
