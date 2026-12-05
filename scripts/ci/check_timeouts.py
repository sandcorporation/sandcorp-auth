#!/usr/bin/env python3
"""워크플로 잡 시간 상한 검사(E4, #205). 사용: check_timeouts.py [워크플로 폴더]  (기본 .github/workflows)

모든 잡에 정수 `timeout-minutes`가 있고 파일별 상한 이하여야 한다. 재사용 워크플로를 부르는 잡(`uses:`)은
둘 수 없어 넘어간다(부른 파일의 몫). 임시 예외는 EXCEPTIONS에 (파일, 잡)으로 적고 상한은 EXCEPTION_LIMIT(10분).
YAML 의존성 없이 들여쓰기만 읽는다(`jobs:` 아래 둘 들여쓴 키가 잡).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

DEFAULT_LIMIT = 10  # PR 검사의 잡 한도(분) — 멈춘 잡만 끊는 안전선
LIMITS = {"image.yml": 25, "release.yml": 10}  # PR 검사가 아닌 파일의 상한(분)
EXCEPTION_LIMIT = 10
EXCEPTIONS: frozenset[tuple[str, str]] = frozenset()  # (파일, 잡) — 지금은 없다

JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(#.*)?$")
KEY = re.compile(r"^    ([A-Za-z0-9_-]+):\s*(.*?)\s*(#.*)?$")


def jobs(text: str) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    in_jobs = False
    current: dict[str, str] | None = None
    for line in text.splitlines():
        if re.match(r"^jobs:\s*(#.*)?$", line):
            in_jobs, current = True, None
            continue
        if in_jobs and re.match(r"^\S", line):
            in_jobs = False
        if not in_jobs:
            continue
        if m := JOB.match(line):
            current = out.setdefault(m.group(1), {})
        elif current is not None and (m := KEY.match(line)):
            current.setdefault(m.group(1), m.group(2))
    return out


def check(folder: Path) -> list[str]:
    problems: list[str] = []
    total = 0
    for path in sorted(folder.glob("*.y*ml")):
        for name, keys in jobs(path.read_text(encoding="utf-8")).items():
            total += 1
            if "uses" in keys:
                continue
            limit = LIMITS.get(path.name, DEFAULT_LIMIT)
            if (path.name, name) in EXCEPTIONS:
                limit = EXCEPTION_LIMIT
            raw = keys.get("timeout-minutes")
            if raw is None:
                problems.append(f"{path.name}: {name}: timeout-minutes 가 없다(기본 360분)")
            elif not raw.isdigit():
                problems.append(f"{path.name}: {name}: timeout-minutes '{raw}' 는 정수가 아니다")
            elif int(raw) > limit:
                problems.append(f"{path.name}: {name}: timeout-minutes {raw} 가 상한 {limit} 을 넘는다")
    if total == 0:
        problems.append("잡을 하나도 찾지 못했다(읽는 쪽이 틀렸을 수 있다)")
    return problems


if __name__ == "__main__":
    found = check(Path(sys.argv[1] if len(sys.argv) > 1 else ".github/workflows"))
    if found:
        print("\n".join(found))
    sys.exit(1 if found else 0)
