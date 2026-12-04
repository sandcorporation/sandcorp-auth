#!/usr/bin/env python3
"""시험 코드 정적 검사(#205). 사용: check_tests.py waits|clock [폴더 ...]  (기본 backend/tests clients/python/tests)

  waits  C1 고정 대기 — time.sleep·asyncio.sleep·Event.wait(timeout) 같은 고정 대기를 막는다. 사건을 기다린다
  clock  C4 시계 — 시험 본문이 실제 시계(datetime.now·utcnow·time.time·date.today)를 읽는 것을 막는다.
         시각은 `frozen_clock` 픽스처나 서비스의 `get_clock()`으로 받는다
위반이 있으면 줄마다 `파일:줄: 이유`를 찍고 종료 코드 1.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

RULES = {
    "waits": {
        "time.sleep": "고정 대기 — 사건을 기다린다",
        "asyncio.sleep": "고정 대기 — 사건을 기다린다",
    },
    "clock": {
        "datetime.now": "실제 시계 — frozen_clock·get_clock() 을 쓴다",
        "datetime.datetime.now": "실제 시계 — frozen_clock·get_clock() 을 쓴다",
        "datetime.utcnow": "실제 시계 — frozen_clock·get_clock() 을 쓴다",
        "datetime.datetime.utcnow": "실제 시계 — frozen_clock·get_clock() 을 쓴다",
        "time.time": "실제 시계 — frozen_clock·get_clock() 을 쓴다",
        "date.today": "실제 시계 — frozen_clock·get_clock() 을 쓴다",
        "datetime.date.today": "실제 시계 — frozen_clock·get_clock() 을 쓴다",
    },
}


def dotted(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def bare_imports(tree: ast.AST, rules: dict[str, str]) -> dict[str, str]:
    """`from time import sleep` 꼴로 들여온 이름 → 규칙 이름."""
    found: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                full = f"{node.module}.{alias.name}"
                if full in rules:
                    found[alias.asname or alias.name] = full
    return found


def scan(path: Path, rules: dict[str, str]) -> list[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as exc:
        return [f"{path}:{exc.lineno}: 읽을 수 없다({exc.msg})"]
    bare = bare_imports(tree, rules)
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        name = bare.get(name, name)
        if name in rules:
            out.append(f"{path}:{node.lineno}: {name}() — {rules[name]}")
    return out


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in RULES:
        print("사용: check_tests.py waits|clock [폴더 ...]", file=sys.stderr)
        return 2
    rules = RULES[argv[0]]
    roots = [Path(p) for p in argv[1:]] or [Path("backend/tests"), Path("clients/python/tests")]
    problems: list[str] = []
    files = 0
    for root in roots:
        for path in sorted(root.rglob("*.py")) if root.is_dir() else [root]:
            files += 1
            problems += scan(path, rules)
    if files == 0:
        print("시험 파일을 하나도 찾지 못했다", file=sys.stderr)
        return 1
    if problems:
        print("\n".join(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
