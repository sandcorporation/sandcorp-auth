#!/usr/bin/env bash
# sandcorp-kit의 계약 벡터(spec/vectors/auth)를 SHA 고정으로 backend/tests/fixtures/kit_vectors/에 복사한다(커밋 대상).
# 쓰는 법: make sync-kit-vectors KIT_SHA=<전체 40자 커밋>  (backend/pyproject.toml의 키트 고정과 같은 판)
set -euo pipefail

sha="${1:?사용법: sync_kit_vectors.sh <키트 전체 커밋 SHA>}"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "전체 40자 커밋 SHA가 필요합니다: $sha" >&2; exit 1; }

repo="https://github.com/sandcorporation/sandcorp-kit"
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="$root/backend/tests/fixtures/kit_vectors"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git clone --quiet --no-checkout --filter=blob:none "$repo" "$work/kit"
git -C "$work/kit" checkout --quiet "$sha" -- spec/vectors/auth

rm -rf "$dest"
mkdir -p "$dest"
cp -R "$work/kit/spec/vectors/auth/." "$dest/"
printf 'repo=%s\ncommit=%s\npath=spec/vectors/auth\n' "$repo" "$sha" > "$dest/SOURCE"
echo "복사 완료: $dest (commit $sha)"
