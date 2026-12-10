"""A browser's authenticator for tests (#211): it makes real WebAuthn answers — an attestation
(`fmt: none`) and assertions, signed with an EC P-256 key — so py_webauthn's checks run for real
(the same idea as `fake_providers` signing id_tokens with a test RSA key).

`options` is the JSON the server's options endpoint answered (base64url strings), `register`
and `authenticate` return the JSON `static/passkey.js` posts back. The keys are made once per
test process: key generation is the only slow part.
"""

import hashlib
import json
import os
import struct
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40

_KEY = ec.generate_private_key(ec.SECP256R1())


def _rp_hash(rp_id: str) -> bytes:
    return hashlib.sha256(rp_id.encode()).digest()


class FakeAuthenticator:
    """One credential. `origin` and `rp_id` are what the browser would put in its answers: a
    test changes them (or `challenge`, `user_handle`, `sign_count`, `uv`) to make a bad one."""

    def __init__(self, rp_id: str, origin: str) -> None:
        self.rp_id = rp_id
        self.origin = origin
        self.credential_id = os.urandom(32)
        self.user_handle: bytes | None = None
        self.sign_count = 0
        self._key = _KEY

    @property
    def id(self) -> str:
        return bytes_to_base64url(self.credential_id)

    def _client_data(self, kind: str, challenge: str, origin: str | None) -> bytes:
        data = {
            "type": kind,
            "challenge": challenge,
            "origin": origin or self.origin,
            "crossOrigin": False,
        }
        return json.dumps(data).encode()

    def _cose_key(self) -> bytes:
        numbers = self._key.public_key().public_numbers()
        key = {
            1: 2,  # kty EC2
            3: -7,  # alg ES256
            -1: 1,  # crv P-256
            -2: numbers.x.to_bytes(32, "big"),
            -3: numbers.y.to_bytes(32, "big"),
        }
        return cbor2.dumps(key)

    def register(
        self,
        options: dict[str, Any],
        *,
        origin: str | None = None,
        rp_id: str | None = None,
        challenge: str | None = None,
        uv: bool = True,
        transports: list[str] | None = None,
    ) -> dict[str, Any]:
        """The credential `navigator.credentials.create()` would give for `options`."""
        self.user_handle = base64url_to_bytes(options["user"]["id"])
        flags = FLAG_UP | FLAG_AT | (FLAG_UV if uv else 0)
        attested = (
            b"\x00" * 16
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self._cose_key()
        )
        auth_data = _rp_hash(rp_id or self.rp_id) + bytes([flags]) + struct.pack(">I", 0) + attested
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        client_data = self._client_data(
            "webauthn.create", challenge or options["challenge"], origin
        )
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "attestationObject": bytes_to_base64url(attestation),
                "transports": transports if transports is not None else ["internal"],
            },
        }

    def authenticate(
        self,
        options: dict[str, Any],
        *,
        origin: str | None = None,
        rp_id: str | None = None,
        challenge: str | None = None,
        uv: bool = True,
        sign_count: int | None = None,
        user_handle: bytes | None = None,
    ) -> dict[str, Any]:
        """The credential `navigator.credentials.get()` would give for `options`. The counter
        goes up by one each time unless `sign_count` says otherwise."""
        self.sign_count = sign_count if sign_count is not None else self.sign_count + 1
        flags = FLAG_UP | (FLAG_UV if uv else 0)
        auth_data = (
            _rp_hash(rp_id or self.rp_id) + bytes([flags]) + struct.pack(">I", self.sign_count)
        )
        client_data = self._client_data("webauthn.get", challenge or options["challenge"], origin)
        signature = self._key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        handle = user_handle if user_handle is not None else self.user_handle
        return {
            "id": self.id,
            "rawId": self.id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": bytes_to_base64url(client_data),
                "authenticatorData": bytes_to_base64url(auth_data),
                "signature": bytes_to_base64url(signature),
                "userHandle": bytes_to_base64url(handle) if handle else None,
            },
        }
