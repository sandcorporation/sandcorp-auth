"""The vector copy is the same kit commit as the pinned dependency (#168)."""

import re
from pathlib import Path

from tests.kit_vectors import VECTORS

BACKEND = Path(__file__).resolve().parents[1]


def _locked_commit() -> str:
    lock = (BACKEND / "uv.lock").read_text(encoding="utf-8")
    found = re.search(
        r'name = "sandcorp-kit"\nversion = "[^"]+"\nsource = \{ git = "[^"]*#([0-9a-f]{40})" \}',
        lock,
    )
    assert found is not None, "sandcorp-kit is not locked from git in uv.lock"
    return found.group(1)


def _copied_commit() -> str:
    source = dict(
        line.split("=", 1) for line in (VECTORS / "SOURCE").read_text().splitlines() if "=" in line
    )
    return source["commit"]


def test_vector_copy_matches_the_locked_kit_commit() -> None:
    assert _copied_commit() == _locked_commit(), (
        "tests/fixtures/kit_vectors is from a different kit commit than uv.lock: "
        "make sync-kit-vectors KIT_SHA=<commit>"
    )


def test_every_vector_file_is_there() -> None:
    names = {path.name for path in VECTORS.glob("*.json")}
    assert names == {
        "authorization.json",
        "cimd-fetch.json",
        "resource-token.json",
        "social.json",
        "totp.json",
    }
