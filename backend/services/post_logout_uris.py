"""Where a client may send the browser after its end-session request (#225).

Registered by the owner only (`manage.py clients logout-uris`, the admin change form), never by
DCR/CIMD. The same shape rules as the client's `redirect_uris` apply (https for a confidential
client, loopback http for a login info public client, the shared rule for other public ones),
plus no whitespace or control character, because the value ends up in a `Location` header.
Matching at request time is the exact string (`end_session.return_address`)."""

from collections.abc import Iterable

from django.db import transaction

from oauth.models import Client
from services import audit
from services.confidential_clients import InvalidRedirectUri, confidential_redirect_uris
from services.public_clients import public_redirect_uris
from services.redirect_uris import valid_redirect_uri

MAX_URIS = 10
MAX_LENGTH = 2048


def checked_post_logout_uris(client: Client, uris: Iterable[object]) -> list[str]:
    """The addresses as given (order kept, duplicates dropped), each acceptable for `client`.
    Empty is fine: it switches the return trip off. Raises InvalidRedirectUri."""
    given: list[str] = []
    for uri in uris:
        if not isinstance(uri, str):
            raise InvalidRedirectUri(f"돌아갈 URI는 문자열이어야 합니다: {uri!r}")
        uri = uri.strip()
        if uri and uri not in given:
            given.append(uri)
    if not given:
        return []
    if client.kind == Client.Kind.MACHINE:
        raise InvalidRedirectUri("기계 클라이언트는 아무도 돌려보내지 않습니다")
    if len(given) > MAX_URIS:
        raise InvalidRedirectUri(f"돌아갈 URI는 {MAX_URIS}개까지입니다")
    for uri in given:
        if len(uri) > MAX_LENGTH or any(
            ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in uri
        ):
            raise InvalidRedirectUri(
                f"돌아갈 URI에 공백·제어 문자가 있거나 너무 깁니다: {uri[:80]!r}"
            )
    if client.allows_login_info:
        return public_redirect_uris(given)
    if client.kind == Client.Kind.CONFIDENTIAL:
        return confidential_redirect_uris(given)
    for uri in given:
        if not valid_redirect_uri(uri):
            raise InvalidRedirectUri(
                "돌아갈 URI가 규칙(https, 또는 localhost·127.0.0.1·[::1]의 http)에 맞지 않습니다: "
                f"{uri}"
            )
    return given


@transaction.atomic
def set_post_logout_redirect_uris(
    client: Client, uris: Iterable[str], *, actor: str, ip: str = ""
) -> list[str]:
    """Replace the client's addresses (empty clears them) and leave an audit record."""
    checked = checked_post_logout_uris(client, uris)
    client.post_logout_redirect_uris = checked
    client.save(update_fields=["post_logout_redirect_uris"])
    record_logout_uris_changed(client, actor=actor, ip=ip)
    return checked


def record_logout_uris_changed(client: Client, *, actor: str, ip: str = "") -> None:
    audit.record(
        audit.CLIENT_LOGOUT_URIS_CHANGED,
        actor=actor,
        client_id=client.client_id,
        ip=ip,
        detail={"uris": list(client.post_logout_redirect_uris)},
    )
