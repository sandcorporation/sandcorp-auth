"""The shape of a member's `sub` (ADR 0003): `m_` + a 26-character ULID (Crockford base32).

A leaf module (no service imports) so the audit log can tell a member from the owner without a
cycle through `services.members`. The owner's username may never start with the prefix.
"""

import re
from typing import Final

MEMBER_SUB_PREFIX: Final = "m_"
MEMBER_SUB_PATTERN: Final = r"m_[0-7][0-9A-HJKMNP-TV-Z]{25}"
_MEMBER_SUB = re.compile(MEMBER_SUB_PATTERN)


def is_member_sub(username: str) -> bool:
    return _MEMBER_SUB.fullmatch(username) is not None
