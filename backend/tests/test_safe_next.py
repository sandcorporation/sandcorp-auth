"""`accounts.session.safe_next`: only a plain path on this host passes (#201)."""

import pytest
from django.test import RequestFactory

from accounts.session import safe_next

ACCEPTED = ["/ok", "/ok?a=b&c=%2Fd", "/account#frag", "/a/b/", "/authorize?client_id=x&state=%5C"]
REJECTED = [
    None,
    "",
    "ok",
    "//evil.test",
    "///evil.test",
    "/\\evil.test",
    "/\\/evil.test",
    "/a\\b",
    "http://evil.test",
    "https://evil.test/x",
    "javascript:alert(1)",
    " /ok",
    "\t/ok",
    "/\t/evil.test",
    "/\n/evil.test",
    "/\r/evil.test",
    "/\x00/ok",
    "/\x1f/ok",
    "/\x7f/ok",
    "/ok\r\nSet-Cookie: a=b",
    "/ok\x0b",
    "/ok x",
    "/ok​x",
]


@pytest.mark.parametrize("secure", [False, True])
@pytest.mark.parametrize("candidate", ACCEPTED)
def test_plain_local_paths_pass(candidate: str, secure: bool) -> None:
    request = RequestFactory().get("/", secure=secure)
    assert safe_next(request, candidate) == candidate


@pytest.mark.parametrize("secure", [False, True])
@pytest.mark.parametrize("candidate", REJECTED)
def test_everything_else_is_refused(candidate: str | None, secure: bool) -> None:
    request = RequestFactory().get("/", secure=secure)
    assert safe_next(request, candidate) is None
