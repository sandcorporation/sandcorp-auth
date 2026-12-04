#!/usr/bin/env python3
"""junit.xml에서 시험 수와 느린 시험 상위를 마크다운으로 찍는다(E3, #205). 사용: junit_report.py <junit.xml> [상위 N]

출력만 한다 — 기준을 넘겨도 실패시키지 않는다(한도는 tests/conftest.py의 TEST_CPU_LIMIT).
`cpu_seconds`는 conftest가 시험 본문마다 남기는 속성(본문 CPU, 픽스처 제외), `time`은 준비 포함 벽시계.
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET


def main(argv: list[str]) -> int:
    if not argv:
        print("사용: junit_report.py <junit.xml> [상위 N]", file=sys.stderr)
        return 2
    top = int(argv[1]) if len(argv) > 1 else 10
    cases = []
    counts = {"통과": 0, "건너뜀": 0, "실패": 0}
    for case in ET.parse(argv[0]).getroot().iter("testcase"):
        if case.find("failure") is not None or case.find("error") is not None:
            counts["실패"] += 1
        elif case.find("skipped") is not None:
            counts["건너뜀"] += 1
        else:
            counts["통과"] += 1
        cpu = next(
            (float(p.get("value", "0")) for p in case.iter("property") if p.get("name") == "cpu_seconds"),
            0.0,
        )
        cases.append((f"{case.get('classname', '')}::{case.get('name', '')}", float(case.get("time", "0")), cpu))
    print(f"### 시험 {len(cases)}개 — " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    print(f"\n벽시계 합 {sum(c[1] for c in cases):.1f}초, 본문 CPU 합 {sum(c[2] for c in cases):.1f}초\n")
    print("| 본문 CPU | 벽시계 | 시험 |\n|---:|---:|---|")
    for name, wall, cpu in sorted(cases, key=lambda c: (c[2], c[1]), reverse=True)[:top]:
        print(f"| {cpu:.2f} | {wall:.2f} | `{name}` |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
