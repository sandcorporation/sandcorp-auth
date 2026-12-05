#!/usr/bin/env bash
# check_timeouts.py 시험. 사용: bash scripts/ci/check_timeouts_test.sh
set -u
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0

check() { # 기대 종료 코드, 이름, 워크플로 내용
  local want="$1" name="$2" body="$3" got
  rm -f "$tmp"/*.yml
  printf '%s\n' "$body" > "$tmp/pr-check.yml"
  python3 "$here/check_timeouts.py" "$tmp" > /dev/null
  got=$?
  if [ "$got" -ne "$want" ]; then echo "FAIL: $name (기대 $want, 실제 $got)"; fail=1; else echo "ok: $name"; fi
}

check 0 "10분 이하" $'jobs:\n  check:\n    runs-on: x\n    timeout-minutes: 10 # 주석\n    steps: []'
check 1 "timeout 없음" $'jobs:\n  check:\n    runs-on: x\n    steps: []'
check 1 "11분은 상한 초과" $'jobs:\n  check:\n    timeout-minutes: 11\n    steps: []'
check 1 "표현식은 못 읽음" $'jobs:\n  check:\n    timeout-minutes: ${{ 3 }}\n    steps: []'
check 0 "uses 잡은 넘어감" $'jobs:\n  check:\n    uses: ./.github/workflows/x.yml'
check 1 "잡이 없으면 실패" $'name: x'
python3 "$here/check_timeouts.py" "$here/../../.github/workflows" && echo "ok: 저장소 워크플로" || { echo "FAIL: 저장소 워크플로"; fail=1; }
exit "$fail"
