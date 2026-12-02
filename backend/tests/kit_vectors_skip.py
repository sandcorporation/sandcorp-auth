"""What the sandcorp-kit contract vectors cannot say about this app, case by case (#168).

`SKIP`: the case needs a kit-only feature the app has no counterpart for (reason inside).
`KNOWN_MISMATCH`: the app and the vector disagree. `verdict` is judged against the app's own
contract documents (`docs/resource-server-token-validation.md`, the ADRs, the existing tests),
never just because the app is the original:
- 「앱 이슈」: the vector matches the contract and the app differs — the app gets fixed;
- 「키트 이슈」: the vector differs from the contract — raised on the kit side.
`issue` is the issue that tracks it. A known mismatch must keep failing (strict): when it starts
to pass, `tests/kit_vectors.py` fails the case so the entry is removed.
"""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Mismatch:
    reason: str
    verdict: Literal["앱 이슈", "키트 이슈"]
    issue: int


SKIP: dict[str, dict[str, str]] = {
    "cimd": {
        "follows_public_redirect": (
            "the app never follows a 3xx when it fetches a CIMD document (it rejects `HTTP status "
            "3xx`, #166); the kit's public gate can follow up to 3 hops"
        ),
    },
    "resource": {
        "tenant_not_string": "the `tenant` claim is the kit's; this server's tokens have none",
        **{
            name: (
                "`scope_map` is the kit resource server's issuer-scope mapping (kit_auth); "
                "this app is the issuer and keeps its scopes as issued"
            )
            for name in (
                "scope_map_flat_scope",
                "scope_map_string_value_is_one_pattern",
                "scope_map_leaves_other_scopes",
            )
        },
    },
    "social": {
        **{
            f"naver_{name}": "the app has no Naver provider"
            for name in (
                "linked_user_signs_in",
                "state_mismatch",
                "no_attempt_in_session",
                "attempt_older_than_600s",
                "user_denied",
                "no_code",
                "code_reused",
                "token_endpoint_500",
                "network_down",
                "token_type_not_bearer",
                "no_access_token",
                "unlinked_identity",
                "resultcode_not_00",
                "profile_without_id",
            )
        },
        "google_unlinked_identity": (
            "a Google identity nobody has linked signs up a new member here (ADR 0003); the kit "
            "answers `identity_not_linked`"
        ),
        "kakao_unlinked_identity": (
            "a Kakao identity nobody has linked signs up a new member here (ADR 0003); the kit "
            "answers `identity_not_linked`"
        ),
        "google_no_access_token": (
            "the app reads only the id_token of Google's token answer and never uses its access "
            "token, so a missing access_token is not an error here"
        ),
    },
}

KNOWN_MISMATCH: dict[str, dict[str, Mismatch]] = {
    "authorization": {
        "token_without_resource": Mismatch(
            "`resource` is optional at /token (RFC 8707); the vector requires it", "키트 이슈", 174
        ),
        "refresh_without_resource": Mismatch(
            "`resource` is optional at /token (RFC 8707); the vector requires it", "키트 이슈", 174
        ),
        "refresh_reused": Mismatch(
            "a refresh token reused within the 30 s concurrent-refresh grace gets its successor "
            "again; the vector reuses at once",
            "키트 이슈",
            175,
        ),
    },
    "resource": {
        "typ_missing": Mismatch(
            "the contract has no rule on `typ` (T1-T5); a token with no typ at all is accepted, "
            "the vector rejects it",
            "키트 이슈",
            176,
        ),
        "typ_jwt_like_id_token": Mismatch(
            "the token contract's header is typ=JWT (§2); the vector wants at+jwt",
            "키트 이슈",
            176,
        ),
        "nbf_in_future": Mismatch("T10: nbf is not compared with the clock", "키트 이슈", 177),
        "nbf_not_number": Mismatch("nbf is not part of the contract (T6/T7)", "키트 이슈", 177),
        "exp_boolean": Mismatch(
            "T7 wants an integer exp; the validator takes a JSON boolean as one "
            "(rejected only as expired)",
            "앱 이슈",
            178,
        ),
    },
    "social": {
        "google_token_type_not_bearer": Mismatch(
            "the token answer's token_type is not checked", "앱 이슈", 179
        ),
        "kakao_token_type_not_bearer": Mismatch(
            "the token answer's token_type is not checked", "앱 이슈", 179
        ),
        "google_id_token_wrong_azp": Mismatch("azp is not checked", "앱 이슈", 180),
        "google_id_token_expired": Mismatch(
            "id_token exp leeway is 60 s here, 30 s in the kit", "앱 이슈", 181
        ),
    },
}
