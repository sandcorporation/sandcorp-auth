"""This server as a trusted issuer of a sandcorp-kit resource server (kit 0.5.0, #176 #177).

The kit's resource-server validation (`sandcorp_kit.auth.tokens.validate_access_token`) is run as
it is, with this server's real JWKS and a really issued token, and the issuer entry that
`docs/resource-server-token-validation.md` tells a kit site to write: `typ` `["JWT"]` (this
server signs `typ=JWT`). `check_nbf` is not needed — the tokens carry no `nbf`, so it is the same
either way.
"""

from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from sandcorp_kit.auth import tokens as kit

from services.signing import published_jwks
from services.tokens import issue_access_token

pytestmark = pytest.mark.django_db

ISS = "https://auth.example.test"
AUDIENCE = "https://api.example.test/api"


def key_source(kid: str) -> jwt.PyJWK | None:
    for jwk in published_jwks()["keys"]:
        if jwk["kid"] == kid:
            return jwt.PyJWK(dict(jwk))
    return None


@pytest.fixture
def issued(signing_key: object, settings: Any) -> str:  # Any: pytest-django fixture
    settings.SITE_URL = ISS  # the token's `iss`
    return issue_access_token(
        sub="user-1", audience=AUDIENCE, client_id="app-1", scopes=["booking.read"]
    )


def trust(**options: object) -> Iterator[None]:
    entry = kit.TrustedIssuer(
        iss=ISS,
        jwks_uri=f"{ISS}/.well-known/jwks.json",
        audience=AUDIENCE,
        key_source=key_source,
        **options,  # type: ignore[arg-type]
    )

    def source() -> kit.TrustedIssuer:
        return entry

    kit.register_issuer(source)
    try:
        yield
    finally:
        kit._extra_issuers.remove(source)


@pytest.fixture
def app_issuer() -> Iterator[None]:
    """The entry the docs prescribe: `typ` JWT, everything else the kit's default."""
    yield from trust(typ=("JWT",))


@pytest.fixture
def app_issuer_nbf_off() -> Iterator[None]:
    yield from trust(typ=("JWT",), check_nbf=False)


@pytest.fixture
def kit_default_issuer() -> Iterator[None]:
    yield from trust()


def test_the_tokens_really_carry_typ_jwt_and_no_nbf(issued: str) -> None:
    assert jwt.get_unverified_header(issued)["typ"] == "JWT"
    assert "nbf" not in jwt.decode(issued, options={"verify_signature": False})


@pytest.mark.usefixtures("app_issuer")
def test_the_kit_takes_this_servers_token_with_typ_jwt(issued: str) -> None:
    access = kit.validate_access_token(issued)

    assert access.sub == "user-1"
    assert access.scopes == {"booking.read"}


@pytest.mark.usefixtures("app_issuer_nbf_off")
def test_check_nbf_off_makes_no_difference_for_these_tokens(issued: str) -> None:
    assert kit.validate_access_token(issued).sub == "user-1"


@pytest.mark.usefixtures("kit_default_issuer")
def test_the_kit_default_typ_refuses_this_servers_token(issued: str) -> None:
    with pytest.raises(kit.TokenRejected) as refused:
        kit.validate_access_token(issued)

    assert refused.value.reason == "typ"
