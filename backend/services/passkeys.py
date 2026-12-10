"""Passkeys — WebAuthn credentials of the owner and of members (#210, #211).

Registration and sign-in each take two requests: `begin_*` makes the options for the browser and
a pending record the view keeps in the session (5 minutes, one use, like the social `state`);
`finish_*` checks the browser's answer against it. The cryptographic checks (challenge, origin,
rp id hash, user presence and verification, signature, sign count) are py_webauthn's
(`verify_registration_response` / `verify_authentication_response`); what is checked here is what
it cannot know: whose credential it is, whether the user handle matches, whether the account may
sign in.

Authenticator options (spec #210): a discoverable credential is required (sign in with no
username), user verification is required, attestation is `none`, algorithms ES256 and RS256; the
account's existing passkeys are excluded at registration. Time is `get_clock()`, random bytes
`get_randomness()`.

A failed sign-in says only that the passkey could not be verified; the reason goes to the audit
log (`login.passkey_failed`), never to the browser. Failures count in the IP rule `login`.
"""

import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, TypedDict
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth.models import User
from django.db import IntegrityError, transaction
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.options_to_json_dict import options_to_json_dict
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from accounts.models import Passkey
from accounts.session import allows_get
from adapters.clock import get_clock
from adapters.randomness import get_randomness
from services import audit, throttle
from services.locks import lock_account
from services.login import IP_RULE
from services.social import ACCOUNT_HOME, account_login_next

RP_NAME: Final = "Sandcorp"
# The device chooser's account label when the account has no email (never `m_<ULID>`).
FALLBACK_LABEL: Final = "Sandcorp 계정"
CHALLENGE_SECONDS: Final = 5 * 60
NAME_MAX: Final = 50
MAX_PASSKEYS: Final = 10
USER_HANDLE_BYTES: Final = 32
ALGORITHMS: Final = [
    COSEAlgorithmIdentifier.ECDSA_SHA_256,
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
]
FAILED_MESSAGE: Final = "패스키를 확인하지 못했습니다. 다시 시도하세요."


class PendingRegistration(TypedDict):
    challenge: str
    user_id: int
    user_handle: str
    name: str
    started_at: float


class PendingLogin(TypedDict):
    challenge: str
    started_at: float


class PasskeyFailed(Exception):
    """The passkey could not be registered or verified. `reason` is for the audit log only."""

    def __init__(self, reason: str, passkey_id: int | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.passkey_id = passkey_id


class InvalidName(Exception):
    """The passkey name is empty or longer than `NAME_MAX`."""


class PasskeyLimit(Exception):
    """The account already has `MAX_PASSKEYS` passkeys."""


class PasskeyNotFound(Exception):
    """No passkey with that pk belongs to the account."""


class LoginLocked(Exception):
    """The address is blocked by the login rule; `wait` seconds until it may try again."""

    def __init__(self, wait: int) -> None:
        super().__init__(str(wait))
        self.wait = wait


@dataclass(frozen=True)
class Verified:
    passkey: Passkey
    user: User


def clean_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned or len(cleaned) > NAME_MAX:
        raise InvalidName(cleaned)
    return cleaned


def _challenge() -> bytes:
    return get_randomness().token_bytes(32)


def _now() -> float:
    return get_clock().now().timestamp()


def _fresh(started_at: object) -> bool:
    if not isinstance(started_at, int | float) or isinstance(started_at, bool):
        return False
    return 0 <= _now() - started_at <= CHALLENGE_SECONDS


def account_label(user: User) -> str:
    """What the browser's device chooser shows for the account."""
    return user.email or FALLBACK_LABEL


def _user_handle(user: User) -> bytes:
    """The account's handle: the one its first passkey has, else a new random one."""
    first = Passkey.objects.filter(user_id=user.pk).order_by("pk").first()
    if first is not None:
        return bytes(first.user_handle)
    return get_randomness().token_bytes(USER_HANDLE_BYTES)


def begin_registration(user: User, name: str) -> tuple[dict[str, Any], PendingRegistration]:
    """Options for `navigator.credentials.create()` and the pending record to keep.
    Raises InvalidName, PasskeyLimit (the end of the add checks again, under the account lock)."""
    name = clean_name(name)
    if Passkey.objects.filter(user_id=user.pk).count() >= MAX_PASSKEYS:
        raise PasskeyLimit
    challenge, handle = _challenge(), _user_handle(user)
    existing = Passkey.objects.filter(user_id=user.pk).order_by("pk")
    options = generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        rp_name=RP_NAME,
        user_id=handle,
        user_name=account_label(user),
        user_display_name=account_label(user),
        challenge=challenge,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=bytes(p.credential_id)) for p in existing
        ],
        supported_pub_key_algs=ALGORITHMS,
    )
    pending = PendingRegistration(
        challenge=bytes_to_base64url(challenge),
        user_id=user.pk,
        user_handle=bytes_to_base64url(handle),
        name=name,
        started_at=_now(),
    )
    return options_to_json_dict(options), pending


def _read_pending_registration(value: object, user: User) -> PendingRegistration:
    if not isinstance(value, Mapping):
        raise PasskeyFailed("no_pending")
    keys = ("challenge", "user_handle", "name")
    if not all(isinstance(value.get(key), str) for key in keys) or value.get("user_id") != user.pk:
        raise PasskeyFailed("no_pending")
    if not _fresh(value.get("started_at")):
        raise PasskeyFailed("pending_expired")
    return PendingRegistration(
        challenge=value["challenge"],
        user_id=user.pk,
        user_handle=value["user_handle"],
        name=value["name"],
        started_at=float(value["started_at"]),
    )


def _transports(credential: Mapping[str, Any]) -> list[str]:
    response = credential.get("response")
    found = response.get("transports") if isinstance(response, Mapping) else None
    return [t for t in found if isinstance(t, str)][:8] if isinstance(found, list) else []


def finish_registration(
    user: User, pending_value: object, credential: Mapping[str, Any], *, ip: str
) -> Passkey:
    """Check the browser's attestation against the pending record and keep the passkey.
    Raises PasskeyFailed, PasskeyLimit. The pending record is spent by the caller (taken out of
    the session) before this is called."""
    pending = _read_pending_registration(pending_value, user)
    try:
        verified = verify_registration_response(
            credential=dict(credential),
            expected_challenge=base64url_to_bytes(pending["challenge"]),
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            require_user_verification=True,
            supported_pub_key_algs=ALGORITHMS,
        )
    except (WebAuthnException, ValueError) as error:
        raise PasskeyFailed("invalid_response") from error
    try:
        with transaction.atomic():
            lock_account(user.pk)  # the account first (`services.locks`)
            if not User.objects.filter(pk=user.pk, is_active=True).exists():
                raise PasskeyFailed("account_inactive")
            if Passkey.objects.filter(user_id=user.pk).count() >= MAX_PASSKEYS:
                raise PasskeyLimit
            passkey = Passkey.objects.create(
                user=user,
                credential_id=verified.credential_id,
                public_key=verified.credential_public_key,
                sign_count=verified.sign_count,
                user_handle=base64url_to_bytes(pending["user_handle"]),
                transports=_transports(credential),
                backed_up=verified.credential_backed_up,
                name=pending["name"],
                created_at=get_clock().now(),
            )
    except IntegrityError as error:
        raise PasskeyFailed("duplicate_credential") from error
    audit.record(
        audit.PASSKEY_ADDED,
        actor=user.get_username(),
        ip=ip,
        detail={"passkey_id": passkey.pk},
    )
    return passkey


def rename(user: User, passkey_id: int, name: str, *, ip: str) -> Passkey:
    """Give the account's passkey a new name. Raises InvalidName, PasskeyNotFound (not this
    account's). Audited only when the name changed."""
    name = clean_name(name)
    with transaction.atomic():
        lock_account(user.pk)
        passkey = Passkey.objects.filter(pk=passkey_id, user_id=user.pk).first()
        if passkey is None:
            raise PasskeyNotFound(str(passkey_id))
        changed = passkey.name != name
        if changed:
            passkey.name = name
            passkey.save(update_fields=["name"])
    if changed:
        audit.record(
            audit.PASSKEY_RENAMED,
            actor=user.get_username(),
            ip=ip,
            detail={"passkey_id": passkey.pk},
        )
    return passkey


def remove(user: User, passkey_id: int, *, ip: str) -> Passkey:
    """Delete the account's passkey. Raises PasskeyNotFound (not this account's, or already
    gone)."""
    with transaction.atomic():
        lock_account(user.pk)
        passkey = Passkey.objects.filter(pk=passkey_id, user_id=user.pk).first()
        if passkey is None:
            raise PasskeyNotFound(str(passkey_id))
        passkey.delete()
    audit.record(
        audit.PASSKEY_REMOVED,
        actor=user.get_username(),
        ip=ip,
        detail={"passkey_id": passkey_id},
    )
    return passkey


def begin_login() -> tuple[dict[str, Any], PendingLogin]:
    """Options for `navigator.credentials.get()` with no username (discoverable credentials)
    and the pending record to keep."""
    challenge = _challenge()
    options = generate_authentication_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        challenge=challenge,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    pending = PendingLogin(challenge=bytes_to_base64url(challenge), started_at=_now())
    return options_to_json_dict(options), pending


def _read_pending_login(value: object) -> bytes:
    if not isinstance(value, Mapping) or not isinstance(value.get("challenge"), str):
        raise PasskeyFailed("no_pending")
    if not _fresh(value.get("started_at")):
        raise PasskeyFailed("pending_expired")
    return base64url_to_bytes(value["challenge"])


def _verify_login(
    pending_value: object, credential: Mapping[str, Any], *, only_user_id: int | None = None
) -> Verified:
    challenge = _read_pending_login(pending_value)
    try:
        raw_id = base64url_to_bytes(str(credential.get("rawId", "")))
    except ValueError as error:
        raise PasskeyFailed("invalid_response") from error
    passkey = Passkey.objects.select_related("user").filter(credential_id=raw_id).first()
    if passkey is None:
        raise PasskeyFailed("unknown_credential")
    response = credential.get("response")
    handle = response.get("userHandle") if isinstance(response, Mapping) else None
    try:
        given = base64url_to_bytes(handle) if isinstance(handle, str) else b""
    except ValueError:
        given = b""
    if not given or not hmac.compare_digest(given, bytes(passkey.user_handle)):
        raise PasskeyFailed("user_handle_mismatch", passkey.pk)
    try:
        verified = verify_authentication_response(
            credential=dict(credential),
            expected_challenge=challenge,
            expected_rp_id=settings.WEBAUTHN_RP_ID,
            expected_origin=settings.WEBAUTHN_ORIGIN,
            credential_public_key=bytes(passkey.public_key),
            credential_current_sign_count=passkey.sign_count,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError) as error:
        raise PasskeyFailed("invalid_response", passkey.pk) from error
    if not passkey.user.is_active:
        raise PasskeyFailed("account_inactive", passkey.pk)
    if only_user_id is not None and passkey.user_id != only_user_id:
        raise PasskeyFailed("other_account", passkey.pk)
    Passkey.objects.filter(pk=passkey.pk).update(
        sign_count=verified.new_sign_count,
        backed_up=verified.credential_backed_up,
        last_used_at=get_clock().now(),
    )
    return Verified(passkey=passkey, user=passkey.user)


def finish_login(
    pending_value: object,
    credential: Mapping[str, Any],
    *,
    ip: str,
    only_user_id: int | None = None,
) -> Verified:
    """The account whose passkey answered the pending challenge. Raises LoginLocked (the
    address is blocked, nothing was judged) and PasskeyFailed. Both are audited; a failure also
    counts in the IP rule `login`. A passkey never makes an account. `only_user_id` is the
    signed-in account of a step-up: another account's passkey fails like any bad answer."""
    ip_key = f"ip:{ip}"
    wait = throttle.check(IP_RULE, ip_key).retry_after
    if wait:
        audit.record(audit.LOGIN_LOCKED, ip=ip, detail={"refused": True, "method": "passkey"})
        raise LoginLocked(wait)
    try:
        verified = _verify_login(pending_value, credential, only_user_id=only_user_id)
    except PasskeyFailed as error:
        detail: dict[str, audit.JSON] = {"reason": error.reason}
        if error.passkey_id is not None:
            detail["passkey_id"] = error.passkey_id
        audit.record(audit.LOGIN_PASSKEY_FAILED, ip=ip, detail=detail)
        throttle.hit(IP_RULE, ip_key)
        raise
    audit.record(
        audit.LOGIN_PASSKEY_SUCCEEDED,
        actor=verified.user.get_username(),
        ip=ip,
        detail={"passkey_id": verified.passkey.pk},
    )
    return verified


def login_next(next_url: str) -> str:
    """Where a passkey sign-in lands, for a `next` already checked by `safe_next`: an app's
    `/authorize` and the admin as they are (a passkey may open them), else the social rule
    (`account_login_next`): the login's own screens and paths GET cannot open go to 「내 계정」."""
    path = urlsplit(next_url).path
    if path == "/authorize" or path.startswith("/" + settings.ADMIN_PATH):
        return next_url if allows_get(path) else ACCOUNT_HOME
    return account_login_next(next_url) or ACCOUNT_HOME
