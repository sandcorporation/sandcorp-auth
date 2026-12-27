#!/usr/bin/env bash
# docs_only.sh 시험. 사용: bash scripts/ci/docs_only_test.sh
set -u
here="$(cd "$(dirname "$0")" && pwd)"
fail=0

check() { # 기대 종료 코드, 이름, 목록
  local want="$1" name="$2" list="$3" got
  printf '%s' "$list" | bash "$here/docs_only.sh"
  got=$?
  if [ "$got" -ne "$want" ]; then
    echo "FAIL: $name (기대 $want, 실제 $got)"
    fail=1
  else
    echo "ok: $name"
  fi
}

check 0 "문서만 → 건너뜀" $'README.md\ndocs/resource-servers.md\ndocs/adr/0001-x.md\nGLOSSARY.md\n'
check 0 "docs 아래 그림도 문서" $'docs/img/a.png\n'
check 1 "문서+코드 → 전체" $'README.md\nbackend/services/x.py\n'
check 1 "workflow 변경 → 전체" $'.github/workflows/pr-check.yml\n'
check 1 "시험이 여는 md → 전체" $'docs/resource-server-token-validation.md\n'
check 1 "시험이 여는 운영 문서 → 전체" $'docs/operations.md\n'
check 1 "이미지에 들어가는 md → 전체" $'backend/adapters/README.md\n'
check 1 "pyproject readme → 전체" $'clients/python/README.md\n'
check 1 "빈 목록 → 전체" ''
check 1 "빈 줄만 → 전체" $'\n\n'
exit "$fail"
