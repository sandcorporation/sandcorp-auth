#!/usr/bin/env bash
# scripts/ci/already_checked.sh 시험 — 가짜 gh와 로컬 저장소. 네트워크·토큰 없음.
#   bash scripts/ci/already_checked_test.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/already_checked.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export GIT_CONFIG_GLOBAL=/dev/null
git init -q --bare -b main "$tmp/origin.git"
git clone -q "$tmp/origin.git" "$tmp/work" 2>/dev/null
cd "$tmp/work"
echo base > f && git add f && git commit -q -m base && git push -q origin HEAD:main
# PR 머리: f 수정. 같은 트리의 병합 커밋(squash)과 다른 트리의 병합 커밋을 만든다.
git checkout -q -b pr && echo pr > f && git commit -qam pr && PRHEAD=$(git rev-parse HEAD)
git push -q origin HEAD:refs/pull/7/head
git checkout -q main && git merge -q --squash pr && git commit -q -m squash && SAME=$(git rev-parse HEAD)
echo other > g && git add g && git commit -q -m other && DIFF=$(git rev-parse HEAD)

# 가짜 gh: FAKE_* 환경변수가 응답을 정한다.
mkdir "$tmp/bin"
cat > "$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
url="$2"
case "$url" in
  */commits/*/pulls) echo "${FAKE_PR:-}" ;;
  */pulls/*) echo "${FAKE_HEAD:-}" ;;
  */workflows/pr-check.yml/runs*) echo "${FAKE_RUNS:-}" ;;
  */actions/runs/*/artifacts) echo "${FAKE_OK:-false}" ;;
esac
GH
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" REPO=o/r

pass=0 fail=0
t() {  # 이름, 기대 종료코드, sha, 환경변수...
  local name="$1" want="$2" sha="$3"; shift 3
  local rc=0
  env "$@" bash "$script" "$sha" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = "$want" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL $name (rc=$rc, 기대 $want)"; fi
}
ok=(FAKE_PR=7 FAKE_HEAD="$PRHEAD" FAKE_RUNS=100 FAKE_OK=true)
t "통과한 PR·같은 트리 → 건너뜀" 0 "$SAME" "${ok[@]}"
t "트리가 다름 → 돈다" 1 "$DIFF" "${ok[@]}"
t "PR을 못 찾음 → 돈다" 1 "$SAME" FAKE_PR= FAKE_HEAD="$PRHEAD" FAKE_RUNS=100 FAKE_OK=true
t "머리 sha가 PR 머리와 다름 → 돈다" 1 "$SAME" FAKE_PR=7 FAKE_HEAD=deadbeef FAKE_RUNS=100 FAKE_OK=true
t "성공한 실행 없음 → 돈다" 1 "$SAME" FAKE_PR=7 FAKE_HEAD="$PRHEAD" FAKE_RUNS= FAKE_OK=true
t "전체 통과 artifact 없는 실행(초안·문서만) → 돈다" 1 "$SAME" FAKE_PR=7 FAKE_HEAD="$PRHEAD" FAKE_RUNS=100 FAKE_OK=false
echo "already_checked_test: 통과 $pass, 실패 $fail"
[ "$fail" = 0 ]
