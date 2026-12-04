#!/usr/bin/env python3
"""시험 쪼개기 금지 검사(F6, #205). 사용: split_lint.py [저장소 루트]

시험 시간은 시험·DB·준비를 줄여서 맞춘다 — matrix·샤드·xdist 같은 쪼개기로 맞추지 않는다.
검사 대상: pr-check.yml(strategy·matrix·needs로 시험 잡 나누기), Makefile·pr-check.yml 의 pytest 인자
(-n·--dist·--shard·--splits·--group), 두 pyproject 의 쪼개기 플러그인. image.yml 의 이미지 matrix는 시험이 아니라 보지 않는다.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

WORKFLOW_BAD = [
    (re.compile(r"^\s*strategy:", re.M), "strategy/matrix — 시험을 칸으로 쪼갠다"),
    (re.compile(r"^\s*matrix:", re.M), "matrix — 시험을 칸으로 쪼갠다"),
]
ARG_BAD = re.compile(r"(?<![\w-])(-n\s*\S+|--numprocesses\S*|--dist\b\S*|--shard\S*|--splits\b\S*|--group\s+\d+|--tx\b\S*)")
DEP_BAD = re.compile(r"pytest-xdist|pytest-split|pytest-shard|pytest-parallel|pytest-run-parallel|pytest-test-groups", re.I)


def scan(root: Path) -> list[str]:
    problems: list[str] = []
    wf = root / ".github/workflows/pr-check.yml"
    mk = root / "Makefile"
    for path in (wf, mk):
        if not path.is_file():
            problems.append(f"{path}: 없다(읽는 쪽이 틀렸을 수 있다)")
    for path in (root / "backend/pyproject.toml", root / "clients/python/pyproject.toml"):
        if path.is_file() and DEP_BAD.search(path.read_text(encoding="utf-8")):
            problems.append(f"{path.relative_to(root)}: 시험 쪼개기 플러그인 의존성")
    if wf.is_file():
        text = wf.read_text(encoding="utf-8")
        for pat, why in WORKFLOW_BAD:
            if pat.search(text):
                problems.append(f"pr-check.yml: {why}")
    for path in (wf, mk):
        if not path.is_file():
            continue
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if "pytest" in code and ARG_BAD.search(code):
                problems.append(f"{path.relative_to(root)}:{no}: pytest 쪼개기 인자 — {code.strip()}")
    return problems


if __name__ == "__main__":
    found = scan(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
    if found:
        print("\n".join(found))
    sys.exit(1 if found else 0)
