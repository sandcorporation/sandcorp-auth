"""`resource-token.json` against the app's resource-server contract (#168): tokens the app
signs (`services.tokens.issue_access_token`, its Ed25519 key, its JWKS) checked by the reference
validator of `docs/resource-server-token-validation.md` (`tests/reference_validator.py`).

Translation of the vector's fixtures: the issuer `iss` is the app's own (`SITE_URL`), the vector's
`iss` values are mapped onto it (a trailing `/` stays a trailing `/`); the vector's owner sub is
`user-1`; the `tenant` claim and the vector's RS256 / `gv` cases are the kit's own and skipped.
Only the verdict and the class of the reason are compared (the validator names a rejection in
its own words).

`typ` and `nbf` cases (kit 0.5.0, #156 #157) are per-issuer policy of the kit's resource server
(`TRUSTED_ISSUERS[...]["typ"]`, `["check_nbf"]`), not rules of the contract (T1-T10 look at
neither) and this app is the issuer: they are `SKIP`ped like `scope_map`. The two
`typ_jwt_allowed_id_token_shape_*` cases stay: the reference validator refuses an ID-token shaped
token by its claims whatever the header says, and `issuer_config` is read but not applied. What a
kit resource server sets for this issuer is checked against the kit itself in
`tests/test_kit_issuer_config.py`."""

import base64
import json
from collections.abc import Mapping
from datetime import UTC, datetime

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings

from adapters.clock import set_clock
from services.signing import active_signing_key, published_jwks, rotate_signing_key
from services.tokens import issue_access_token
from tests.conftest import FrozenClock
from tests.kit_vectors import Case, cases, check, load
from tests.reference_validator import (
    JwksCache,
    JwkSet,
    TokenRejected,
    validate_access_token,
)

VECTOR = load("resource-token.json")
FIXTURES = VECTOR["fixtures"]
KEYS = {"claims", "audience", "advance", "typ", "sign", "rotate_after_warmup"}
KEYS |= {"jwks_down_after_warmup"}
KEYS |= {"issuer_config"}
KEYS |= {"scope_map"}  # kit 0.2.0: skipped below (the app has no scope_map)

pytestmark = pytest.mark.django_db

START = datetime(2026, 3, 1, 9, 0, tzinfo=UTC)

# The reference validator's message → the vector reasons it means.
REASONS: dict[str, set[str]] = {
    "malformed token": {"malformed"},
    "alg must be EdDSA and kid must be present": {"alg"},
    "unknown kid": {"unknown_kid"},
    "bad signature or missing claim": {"signature", "claims"},
    "claim has the wrong type": {"claims"},
    "wrong issuer": {"untrusted_issuer"},
    "wrong audience": {"audience"},
    "expired": {"expired"},
}


def b64(data: Mapping[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def translate_iss(value: object) -> object:
    vector_iss = FIXTURES["issuer"]["iss"]
    if value == vector_iss:
        return settings.SITE_URL
    if value == vector_iss + "/":
        return settings.SITE_URL + "/"
    return value


def mint(case: Case) -> str:
    spec = FIXTURES["token"]
    issued = issue_access_token(
        sub=spec["sub"],
        audience=FIXTURES["issuer"]["audience"],
        client_id=spec["client_id"],
        scopes=[spec["scope"]],
    )
    claims = jwt.decode(issued, options={"verify_signature": False})
    for name, value in case.get("claims", {}).items():
        if value is None:
            claims.pop(name, None)
        else:
            claims[name] = translate_iss(value) if name == "iss" else value
    key = active_signing_key()
    header: dict[str, object] = {"kid": key.kid}
    typ = case.get("typ", "at+jwt")
    # PyJWT writes `typ: JWT` itself unless it is told `None`: a vector without `typ` must
    # really have none.
    header["typ"] = typ
    sign = case.get("sign")
    if sign is None:
        token = jwt.encode(claims, key.private_key, algorithm="EdDSA", headers=header)
        assert jwt.get_unverified_header(token).get("typ") == typ  # None: no typ at all
        return token
    if sign == "hs256":
        return jwt.encode(claims, "x" * 32, algorithm="HS256", headers=header)
    if sign == "none":
        return f"{b64(header | {'alg': 'none'})}.{b64(claims)}."
    if sign == "other_key":
        other = Ed25519PrivateKey.generate()
        return jwt.encode(claims, other, algorithm="EdDSA", headers=header | {"kid": "other"})
    if sign == "tamper_payload":
        head, _, signature = jwt.encode(
            claims, key.private_key, algorithm="EdDSA", headers=header
        ).split(".")
        return ".".join([head, b64(claims | {"scope": "booking.*"}), signature])
    assert sign == "garbage", f"unknown sign {sign}"
    return "not-a-jwt"


@pytest.mark.parametrize("case", cases(VECTOR, KEYS))
def test_case(case: Case, signing_key: object) -> None:
    check("resource", case["name"], lambda: run(case))


def run(case: Case) -> None:
    clock = FrozenClock(START)
    previous = set_clock(clock)
    serving = True

    def fetch_jwks() -> JwkSet:
        if not serving:
            raise OSError("JWKS endpoint is down")
        jwks: JwkSet = published_jwks()  # type: ignore[assignment]  # same JWK shape
        return jwks

    try:
        cache = JwksCache(fetch_jwks, clock)
        warm = issue_access_token(
            sub="user-1", audience=FIXTURES["issuer"]["audience"], client_id="warmup", scopes=["x"]
        )
        validate_access_token(
            warm,
            jwks=cache,
            audience=FIXTURES["issuer"]["audience"],
            owner_sub="user-1",
            required_scope="x",
            clock=clock,
        )
        if case.get("rotate_after_warmup"):
            rotate_signing_key()
        if case.get("jwks_down_after_warmup"):
            serving = False
            clock.advance(601)
        token = mint(case)
        clock.advance(case.get("advance", 0))
        expect = case["expect"]
        try:
            access = validate_access_token(
                token,
                jwks=cache,
                audience=case.get("audience") or FIXTURES["issuer"]["audience"],
                owner_sub="user-1",
                required_scope="booking.read",
                clock=clock,
            )
        except TokenRejected as error:
            assert not expect["accepted"], f"the validator rejected a good token: {error}"
            assert expect["reason"] in REASONS[str(error)], f"{error!s} is not {expect['reason']}"
        else:
            assert expect["accepted"], f"the validator accepted a token that must fail: {expect}"
            assert access.scopes == {"booking.read"}
    finally:
        set_clock(previous)
