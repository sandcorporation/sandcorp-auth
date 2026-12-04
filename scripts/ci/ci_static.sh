#!/usr/bin/env bash
# 정적 검사(린트·타입)를 시험과 겹쳐 돌린다(C3, #205). 저장소 루트에서 부른다.
#   ci_static.sh start  검사를 백그라운드로 띄운다 — 가장 낮은 우선순위(nice 19)라 시험·DB가 코어를 먼저 쓴다.
#                       시험 CPU 한도는 CPU 초라 겹침에 안 걸린다.
#   ci_static.sh wait   띄운 검사가 끝나길 기다려 로그를 찍는다. 하나라도 실패하면 종료 코드 1.
# 결과 폴더는 RUNNER_TEMP(러너의 작업 임시 폴더) 아래 — start·wait 두 호출이 나눠 쓴다.
set -u
mode="${1:-}"
[ -n "${RUNNER_TEMP:-}" ] || { echo "ci_static.sh 는 RUNNER_TEMP 가 필요하다" >&2; exit 2; }
dir="$RUNNER_TEMP/ci-static"
names=(lint typecheck workflow-lint)
cmds=("make lint" "make typecheck" "make workflow-lint")

run_all() {
  local pids=() i
  for i in "${!cmds[@]}"; do
    (
      start=$(date +%s)
      nice -n 19 bash -c "${cmds[$i]}" > "$dir/${names[$i]}.log" 2>&1
      echo "$? $(($(date +%s) - start))" > "$dir/${names[$i]}.status"
    ) &
    pids+=($!)
  done
  wait "${pids[@]}"
  touch "$dir/done"
}

case "$mode" in
  start)
    rm -rf "$dir" && mkdir -p "$dir"
    (run_all) > /dev/null 2>&1 &  # 단계가 하위 셸의 출력을 기다리지 않게 떼어 둔다
    ;;
  wait)
    [ -d "$dir" ] || { echo "::error::ci_static.sh start 가 먼저 돌지 않았다"; exit 1; }
    for _ in $(seq 1200); do
      [ -f "$dir/done" ] && break
      sleep 0.25
    done
    failed=0
    for i in "${!cmds[@]}"; do
      code=missing secs=0
      [ -f "$dir/${names[$i]}.status" ] && read -r code secs < "$dir/${names[$i]}.status"
      echo "::group::${names[$i]} — 종료 ${code}, ${secs}초: ${cmds[$i]}"
      cat "$dir/${names[$i]}.log" 2> /dev/null
      echo "::endgroup::"
      [ "$code" = 0 ] || { echo "::error::${names[$i]} 실패(종료 ${code})"; failed=1; }
    done
    exit "$failed"
    ;;
  *)
    echo "사용: ci_static.sh start|wait" >&2
    exit 2
    ;;
esac
