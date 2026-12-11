"""Signing keys: create, rotate, list, and publish (JWKS) the keys that sign tokens.

Two algorithms, one active key each: EdDSA (Ed25519) signs everything, RS256 (RSA) only the
client_credentials tokens of a resource marked RS256 (#223, ADR 0006). Private keys are stored
only sealed (`services.crypto`).
"""

import base64
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal, TypedDict, overload

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_der_private_key,
)
from django.conf import settings
from django.db import transaction
from django.db.models import Q

from adapters.clock import get_clock
from adapters.randomness import get_randomness
from oauth.models import SigningKey
from services.crypto import open_sealed, pack

EDDSA: Final = "EdDSA"
RS256: Final = "RS256"
ALGORITHM: Final = EDDSA  # what signs everything but an RS256 resource's machine tokens
ALGORITHMS = (EDDSA, RS256)
RSA_KEY_BITS = 3072
RSA_PUBLIC_EXPONENT = 65537  # the JWK `e` is "AQAB"


class NoActiveSigningKey(Exception):
    """No active signing key of the algorithm: run `manage.py signing_keys create`."""


class ActiveSigningKeyExists(Exception):
    """`create` refused because a key of that algorithm is already active (use `rotate`)."""


class OkpJwk(TypedDict):
    kty: Literal["OKP"]
    crv: Literal["Ed25519"]
    kid: str
    x: str
    alg: Literal["EdDSA"]
    use: Literal["sig"]


class RsaJwk(TypedDict):
    kty: Literal["RSA"]
    kid: str
    n: str
    e: str
    alg: Literal["RS256"]
    use: Literal["sig"]


PublicJwk = OkpJwk | RsaJwk


class PublicJwkSet(TypedDict):
    keys: list[PublicJwk]


@dataclass(frozen=True)
class ActiveKey[K: (Ed25519PrivateKey, rsa.RSAPrivateKey)]:
    kid: str
    algorithm: str
    private_key: K


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def random_token(n_bytes: int = 16) -> str:
    """A urlsafe random string from the randomness adapter (kid, jti)."""
    return b64url(get_randomness().token_bytes(n_bytes))


def new_client_id() -> str:
    """A fresh `client_id`: `random_token()` drawn again until it does not start with `-`.

    A leading `-` makes argparse read `--client-id <id>` as an option (#155), so ids stay the
    same shape, length and alphabet but never begin with it.
    """
    while (client_id := random_token()).startswith("-"):
        pass
    return client_id


def generate_rsa_key(bits: int) -> rsa.RSAPrivateKey:
    """A new RSA private key (the randomness adapter is not used: OpenSSL draws its own)."""
    return rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=bits)


def _check_algorithm(algorithm: str) -> None:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"unknown signing algorithm: {algorithm}")


def _new_key(now: datetime, algorithm: str) -> SigningKey:
    if algorithm == RS256:
        rsa_key = generate_rsa_key(RSA_KEY_BITS)
        modulus = rsa_key.public_key().public_numbers().n
        return SigningKey.objects.create(
            kid=random_token(),
            algorithm=RS256,
            public_key=b64url(modulus.to_bytes((modulus.bit_length() + 7) // 8, "big")),
            private_key_sealed=pack(
                rsa_key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
            ),
            created_at=now,
            active=True,
        )
    seed = get_randomness().token_bytes(32)
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return SigningKey.objects.create(
        kid=random_token(),
        algorithm=EDDSA,
        public_key=b64url(public_raw),
        private_key_sealed=pack(seed),
        created_at=now,
        active=True,
    )


def create_signing_key(algorithm: str = EDDSA) -> SigningKey:
    """Create the first active key of `algorithm`. Raises ActiveSigningKeyExists if one is
    active."""
    _check_algorithm(algorithm)
    with transaction.atomic():
        if SigningKey.objects.select_for_update().filter(active=True, algorithm=algorithm).exists():
            raise ActiveSigningKeyExists
        return _new_key(get_clock().now(), algorithm)


def rotate_signing_key(algorithm: str = EDDSA) -> SigningKey:
    """Make a new active key of `algorithm` and retire its current one (if any) as of now. The
    active key of the other algorithm is not touched."""
    _check_algorithm(algorithm)
    now = get_clock().now()
    with transaction.atomic():
        SigningKey.objects.select_for_update().filter(active=True, algorithm=algorithm).update(
            active=False, retired_at=now
        )
        return _new_key(now, algorithm)


def list_signing_keys() -> list[SigningKey]:
    return list(SigningKey.objects.order_by("-created_at", "-id"))


@overload
def active_signing_key(algorithm: Literal["EdDSA"] = ...) -> ActiveKey[Ed25519PrivateKey]: ...
@overload
def active_signing_key(algorithm: Literal["RS256"]) -> ActiveKey[rsa.RSAPrivateKey]: ...
@overload
def active_signing_key(
    algorithm: str,
) -> ActiveKey[Ed25519PrivateKey] | ActiveKey[rsa.RSAPrivateKey]: ...
def active_signing_key(
    algorithm: str = EDDSA,
) -> ActiveKey[Ed25519PrivateKey] | ActiveKey[rsa.RSAPrivateKey]:
    """The active key of `algorithm`. Raises NoActiveSigningKey: a token of an algorithm is never
    signed with the other algorithm's key."""
    _check_algorithm(algorithm)
    key = SigningKey.objects.filter(active=True, algorithm=algorithm).first()
    if key is None:
        raise NoActiveSigningKey(
            f"no active {algorithm} signing key; "
            f"run `manage.py signing_keys create --algorithm {algorithm}`"
        )
    secret = open_sealed(key, "private_key_sealed")
    if algorithm == RS256:
        private_key = load_der_private_key(secret, password=None)
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError("the RS256 signing key is not an RSA key")
        return ActiveKey(kid=key.kid, algorithm=algorithm, private_key=private_key)
    return ActiveKey(
        kid=key.kid, algorithm=algorithm, private_key=Ed25519PrivateKey.from_private_bytes(secret)
    )


def published_jwks() -> PublicJwkSet:
    """The active keys plus keys retired within ACCESS_TOKEN_LIFETIME (their tokens may live), of
    both algorithms."""
    grace_start = get_clock().now() - settings.ACCESS_TOKEN_LIFETIME
    keys = SigningKey.objects.filter(Q(active=True) | Q(retired_at__gte=grace_start)).order_by(
        "-active", "-created_at", "-id"
    )
    return {"keys": [_public_jwk(key) for key in keys]}


def _public_jwk(key: SigningKey) -> PublicJwk:
    if key.algorithm == RS256:
        return {
            "kty": "RSA",
            "kid": key.kid,
            "n": key.public_key,
            "e": b64url(RSA_PUBLIC_EXPONENT.to_bytes(3, "big")),
            "alg": "RS256",
            "use": "sig",
        }
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": key.kid,
        "x": key.public_key,
        "alg": "EdDSA",
        "use": "sig",
    }
