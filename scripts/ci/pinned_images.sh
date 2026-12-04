#!/usr/bin/env bash
# 외부 이미지가 digest로 고정됐는지 본다(B10, #205). 떠다니는 태그는 상류가 옮기면 CI·배포가 흔들린다.
# 보는 곳: docker-compose*.yml 의 `image:`(환경변수 `$`가 든 값은 제외), Dockerfile 의 FROM·COPY --from(앞 단계 이름 제외).
# 고정 모양: `이름:태그@sha256:<64 hex>`. 사용: pinned_images.sh [저장소 루트]
set -euo pipefail
cd "${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
bad=0
pinned() { [[ "$1" =~ @sha256:[0-9a-f]{64}$ ]]; }
report() { echo "고정 안 됨: $1:$2: $3"; bad=$((bad + 1)); }
for f in docker-compose*.yml; do
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    [[ "$line" =~ ^[[:space:]]*(-[[:space:]]+)?image:[[:space:]]*([^#]*) ]] || continue
    v="${BASH_REMATCH[2]}"; v="${v%"${v##*[![:space:]]}"}"
    [ -z "$v" ] || [[ "$v" == *'$'* ]] || pinned "$v" || report "$f" "$n" "$v"
  done < "$f"
done
stages=" "
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  if [[ "$line" =~ ^FROM[[:space:]]+([^[:space:]]+)([[:space:]]+AS[[:space:]]+([^[:space:]]+))? ]]; then
    img="${BASH_REMATCH[1]}"
    stage="${BASH_REMATCH[3]:-}" # pinned()가 =~ 로 BASH_REMATCH를 덮으니 먼저 꺼낸다
    [[ "$stages" == *" $img "* ]] || pinned "$img" || report Dockerfile "$n" "FROM $img"
    [ -z "$stage" ] || stages="$stages$stage "
  elif [[ "$line" =~ ^COPY[[:space:]]+--from=([^[:space:]]+) ]]; then
    img="${BASH_REMATCH[1]}"
    [[ "$stages" == *" $img "* ]] || pinned "$img" || report Dockerfile "$n" "COPY --from=$img"
  fi
done < Dockerfile
[ "$bad" -eq 0 ]
