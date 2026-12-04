#!/usr/bin/env bash
# split_lint.py 시험. 사용: bash scripts/ci/split_lint_test.sh
set -u
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0

make_repo() { # 워크플로 내용, Makefile 내용
  rm -rf "$tmp/r" && mkdir -p "$tmp/r/.github/workflows" "$tmp/r/backend"
  printf '%s\n' "$1" > "$tmp/r/.github/workflows/pr-check.yml"
  printf '%s\n' "$2" > "$tmp/r/Makefile"
  printf '[project]\nname = "x"\n' > "$tmp/r/backend/pyproject.toml"
}
check() { # 기대 종료 코드, 이름
  python3 "$here/split_lint.py" "$tmp/r" > /dev/null
  local got=$?
  if [ "$got" -ne "$1" ]; then echo "FAIL: $2 (기대 $1, 실제 $got)"; fail=1; else echo "ok: $2"; fi
}

make_repo $'jobs:\n  check:\n    steps: []' $'test:\n\tuv run pytest'
check 0 "쪼개기 없음"
make_repo $'jobs:\n  check:\n    strategy:\n      matrix:\n        shard: [1, 2]' $'test:\n\tuv run pytest'
check 1 "matrix"
make_repo $'jobs:\n  check:\n    steps: []' $'test:\n\tuv run pytest -n auto'
check 1 "xdist -n"
make_repo $'jobs:\n  check:\n    steps:\n      - run: uv run pytest --shard-id=1' $'test:\n\tuv run pytest'
check 1 "shard 인자"
make_repo $'jobs:\n  check:\n    steps: []' $'test:\n\tuv run pytest'
printf '[project]\ndependencies = ["pytest-xdist"]\n' > "$tmp/r/backend/pyproject.toml"
check 1 "xdist 의존성"
python3 "$here/split_lint.py" "$here/../.." && echo "ok: 저장소" || { echo "FAIL: 저장소"; fail=1; }
exit "$fail"
