#!/usr/bin/env bash
# check_tests.py 시험. 사용: bash scripts/ci/check_tests_test.sh
set -u
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0

check() { # 기대 종료 코드, 모드, 이름, 파일 내용
  local want="$1" mode="$2" name="$3" body="$4" got
  printf '%s\n' "$body" > "$tmp/test_x.py"
  python3 "$here/check_tests.py" "$mode" "$tmp" > /dev/null
  got=$?
  if [ "$got" -ne "$want" ]; then echo "FAIL: $name (기대 $want, 실제 $got)"; fail=1; else echo "ok: $name"; fi
}

check 1 waits "time.sleep" $'import time\ndef test_a():\n    time.sleep(1)'
check 1 waits "from time import sleep" $'from time import sleep\ndef test_a():\n    sleep(0.1)'
check 1 waits "asyncio.sleep" $'import asyncio\nasync def test_a():\n    await asyncio.sleep(1)'
check 0 waits "대기 없음" $'def test_a():\n    assert True'
check 1 clock "datetime.now" $'from datetime import datetime\ndef test_a():\n    datetime.now()'
check 1 clock "time.time" $'import time\ndef test_a():\n    time.time()'
check 1 clock "date.today" $'from datetime import date\ndef test_a():\n    date.today()'
check 0 clock "고정 시각 생성은 허용" $'from datetime import UTC, datetime\ndef test_a():\n    datetime(2026, 1, 1, tzinfo=UTC)'
check 0 clock "sleep은 clock 규칙이 아님" $'import time\ndef test_a():\n    time.sleep(1)'

# 빈 폴더는 읽는 쪽이 틀렸을 수 있으니 통과로 치지 않는다
mkdir "$tmp/empty"
python3 "$here/check_tests.py" waits "$tmp/empty" > /dev/null 2>&1 && { echo "FAIL: 빈 폴더가 통과"; fail=1; } || echo "ok: 빈 폴더 → 실패"
# 실제 시험 폴더가 지금 깨끗하다
(cd "$here/../.." && python3 scripts/ci/check_tests.py waits && python3 scripts/ci/check_tests.py clock) && echo "ok: 저장소 시험 코드" || { echo "FAIL: 저장소 시험 코드"; fail=1; }
exit "$fail"
