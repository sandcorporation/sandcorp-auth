#!/usr/bin/env bash
# 표준입력의 바뀐 파일 목록(줄마다 경로)이 「문서만」이면 종료 코드 0, 아니면 1. 빈 목록은 1(전체 검사).
# 「문서」의 정의는 이 파일 한 곳 — pr-check.yml이 문서만 바뀐 PR에서 무거운 단계를 건너뛸 때 쓴다(#195).
# 시험·빌드·이미지가 읽는 문서는 문서가 아니다:
#   backend/**  — 시험 입력이거나 이미지에 COPY된다(Dockerfile `COPY backend/`, backend/*/README.md 포함)
#   clients/**  — clients/python/README.md는 pyproject `readme`(빌드·uv sync가 읽는다)
#   docs/resource-server-token-validation.md — backend/tests/test_withdrawal.py·test_docs_client_commands.py가 연다(예시를 실행)
#   docs/operations.md — backend/tests/test_docs_client_commands.py가 연다(클라이언트 만들기 예를 실행)
set -euo pipefail

is_doc() {
  case "$1" in
    backend/* | clients/*) return 1 ;;
    docs/resource-server-token-validation.md | docs/operations.md) return 1 ;;
    docs/* | *.md) return 0 ;;
    *) return 1 ;;
  esac
}

count=0
while IFS= read -r path; do
  [ -n "$path" ] || continue
  count=$((count + 1))
  is_doc "$path" || exit 1
done
[ "$count" -gt 0 ]
