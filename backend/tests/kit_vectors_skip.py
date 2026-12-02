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
        **{
            name: (
                "`typ` is the kit resource server's per-issuer policy "
                "(`TRUSTED_ISSUERS[...][typ]`, "
                "kit_auth); this app is the issuer and signs `typ=JWT`, its contract has no rule "
                "on it (T1-T5). Checked against the kit itself in `test_kit_issuer_config.py`"
            )
            for name in (
                "typ_missing",
                "typ_jwt_like_id_token",
                "typ_application_at_jwt",
                "typ_jwt_allowed_by_issuer",
                "typ_at_jwt_still_allowed_with_list",
                "typ_allowed_is_case_insensitive",
                "typ_single_string_form",
                "typ_single_string_form_refuses_others",
                "typ_outside_issuer_list",
                "typ_missing_with_issuer_list",
            )
        },
        **{
            name: (
                "`nbf` is the kit resource server's per-issuer policy (`check_nbf`, kit_auth); "
                "this app is the issuer, its tokens carry no `nbf` and T10 compares no `nbf` "
                "with the clock. Checked against the kit itself in `test_kit_issuer_config.py`"
            )
            for name in (
                "nbf_in_future",
                "nbf_within_leeway",
                "nbf_not_number",
                "nbf_check_explicit_on",
                "nbf_in_future_ignored_when_check_off",
                "nbf_not_number_ignored_when_check_off",
                "nbf_absent_passes_either_way",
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

KNOWN_MISMATCH: dict[str, dict[str, Mismatch]] = {}
