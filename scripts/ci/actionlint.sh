#!/usr/bin/env bash
# 워크플로 파일을 actionlint로 검사한다(F9, #205) — 파싱이 깨진 워크플로를 push 앞에서 잡는다.
# 바이너리는 고정 판을 받아 sha256을 확인한다(공개 릴리스, 비밀 없음). 저장소 루트에서 부른다. 로컬: make workflow-lint
set -euo pipefail
VERSION=1.7.12
case "$(uname -m)" in
  x86_64) arch=amd64 sum=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 ;;
  aarch64 | arm64) arch=arm64 sum=325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6 ;;
  *) echo "actionlint: 지원하지 않는 아키텍처 $(uname -m)" >&2; exit 2 ;;
esac
os=linux
[ "$(uname -s)" = Linux ] || { echo "actionlint: Linux만 지원한다(로컬은 다른 방법으로 설치)" >&2; exit 2; }
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/actionlint-$VERSION"
if [ ! -x "$dir/actionlint" ]; then
  mkdir -p "$dir"
  tgz="$dir/a.tgz"
  curl -fsSL --retry 3 -o "$tgz" "https://github.com/rhysd/actionlint/releases/download/v$VERSION/actionlint_${VERSION}_${os}_${arch}.tar.gz"
  echo "$sum  $tgz" | sha256sum -c --quiet - || { echo "actionlint: sha256 불일치" >&2; rm -f "$tgz"; exit 1; }
  tar -xzf "$tgz" -C "$dir" actionlint
fi
# shellcheck(러너에 있고 로컬엔 없을 수 있다)는 끈다 — 같은 입력이 어디서나 같은 결과를 내게. 의도한 단어 분리($TESTS)·mode=done을 문서 오탐한다.
"$dir/actionlint" -color -shellcheck=
