"""Readers and the pass / skip / known-mismatch gate for the sandcorp-kit contract vectors (#168).

The vectors are a copy of the kit's `spec/vectors/auth` (`make sync-kit-vectors`, pinned to the
kit commit in `pyproject.toml`; `tests/fixtures/kit_vectors/SOURCE` says which). Every runner
walks its file case by case and, like the kit's own runners, FAILS on an input key it does not
know (`cases(vector, KEYS)`), so a case is never skipped by accident.

`check(file, name, run)` is the one gate:
- `SKIP[file][name]` — the case needs a kit-only feature the app has no counterpart for:
  `pytest.skip`;
- `KNOWN_MISMATCH[file][name]` — the app and the vector disagree and an issue tracks it: the case
  must still FAIL (`xfail`, strict); once it passes, the test fails so the entry gets removed;
- anything else must pass.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.kit_vectors_skip import KNOWN_MISMATCH, SKIP

VECTORS = Path(__file__).resolve().parent / "fixtures" / "kit_vectors"

# JSON vector files have no static shape (the kit's spec/vectors/README.md defines it).
Vector = dict[str, Any]  # Any: JSON boundary
Case = dict[str, Any]  # Any: JSON boundary


def load(name: str) -> Vector:
    data: Vector = json.loads((VECTORS / name).read_text(encoding="utf-8"))
    return data


def cases(vector: Vector, keys: set[str]) -> list[Any]:  # Any: pytest.param
    """The cases as pytest params. A key outside `keys` is an input the runner does not know."""
    names = [case["name"] for case in vector["cases"]]
    assert len(names) == len(set(names)), "case names must be unique"
    for case in vector["cases"]:
        unknown = case.keys() - keys - {"name", "expect"}
        assert not unknown, f"{case['name']}: unknown key {sorted(unknown)}"
    return [pytest.param(case, id=case["name"]) for case in vector["cases"]]


def drop_none(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:  # Any: JSON
    """`base` with `override` laid over it; a null in `override` removes the key."""
    merged = {**base, **override}
    return {key: value for key, value in merged.items() if value is not None}


def check(file: str, name: str, run: Callable[[], None]) -> None:
    """Run one vector case under the skip / known-mismatch lists of `file`."""
    if name in SKIP.get(file, {}):
        pytest.skip(SKIP[file][name])
    known = KNOWN_MISMATCH.get(file, {}).get(name)
    if known is None:
        run()
        return
    try:
        run()
    except AssertionError:
        pytest.xfail(f"{known.verdict} #{known.issue}: {known.reason}")
    pytest.fail(
        f"{file}/{name} now passes — remove it from KNOWN_MISMATCH "
        f"(was {known.verdict} #{known.issue})"
    )
