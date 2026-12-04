#!/usr/bin/env bash
# main push의 커밋 <sha>가 PR 검사를 이미 통과한 내용이면 종료 코드 0(건너뜀), 아니면 1(돈다). 판정 못 하면 1 — 안전 쪽(#199).
#   GH_TOKEN·REPO(소유자/저장소) 환경변수, 현재 디렉터리는 <sha>가 체크아웃된 저장소.
# 통과로 치는 조건(전부):
#   1. <sha>가 병합된 PR 하나의 병합 커밋이다(commits/<sha>/pulls).
#   2. 그 PR 머리 커밋의 트리 = <sha>의 트리. squash 병합이라도 PR이 병합 시점 main 위에 있으면 같다(뒤처졌으면 다르다 → 돈다).
#   3. 그 머리 sha의 pr-check(pull_request) 실행 중 성공한 것이 있고, 그 실행이 전체 모드(린트·타입·시험)에서만 올리는
#      artifact `pr-check-full-pass`를 갖고 있다(초안·문서만 실행엔 없다). jobs API의 steps는 방금 끝난 실행엔 비어 있어 못 쓴다.
set -uo pipefail
sha="${1:?sha}"
repo="${REPO:?REPO}"

say() { echo "already_checked: $*" >&2; }

pr=$(gh api "repos/$repo/commits/$sha/pulls" --jq '[.[]|select(.merged_at!=null)|.number]|if length==1 then .[0] else empty end' 2>/dev/null) || pr=""
[ -n "$pr" ] || { say "병합된 PR 하나를 못 찾음 → 돈다"; exit 1; }

head=$(gh api "repos/$repo/pulls/$pr" --jq .head.sha 2>/dev/null) || head=""
[ -n "$head" ] || { say "PR #$pr 머리 sha를 못 읽음 → 돈다"; exit 1; }

git fetch -q --depth=1 origin "refs/pull/$pr/head" 2>/dev/null || { say "PR #$pr 머리를 못 받음 → 돈다"; exit 1; }
[ "$(git rev-parse FETCH_HEAD)" = "$head" ] || { say "받은 머리가 PR 머리와 다름 → 돈다"; exit 1; }
[ "$(git rev-parse 'FETCH_HEAD^{tree}')" = "$(git rev-parse "$sha^{tree}")" ] || { say "트리가 PR 머리와 다름 → 돈다"; exit 1; }

runs=$(gh api "repos/$repo/actions/workflows/pr-check.yml/runs?head_sha=$head&event=pull_request&status=success" --jq '.workflow_runs[].id' 2>/dev/null) || runs=""
for run in $runs; do
  ok=$(gh api "repos/$repo/actions/runs/$run/artifacts" --jq '[.artifacts[]|select(.name=="pr-check-full-pass" and .expired==false)]|length>0' 2>/dev/null) || ok=""
  if [ "$ok" = "true" ]; then
    say "PR #$pr 머리 ${head:0:7} 의 실행 $run 이 전체 검사를 통과함(표시 artifact), 트리 같음 → 건너뜀"
    exit 0
  fi
done
say "통과한 전체 실행을 못 찾음 → 돈다"
exit 1
