#!/usr/bin/env bash
# image_content.sh 시험. 사용: bash scripts/ci/image_content_test.sh
set -u
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fail=1; }

# 임시 저장소: 스크립트를 복사해 해시가 입력에만 달린 것을 본다
cd "$tmp" && git init -q . && git config user.email t@t && git config user.name t
mkdir -p scripts/ci backend docs clients
cp "$here/image_content.sh" scripts/ci/
echo 'FROM x' > Dockerfile; : > .dockerignore; echo a > backend/a.py; echo d > docs/d.md; echo c > clients/c.py
git add -A && git commit -qm init
h0=$(bash scripts/ci/image_content.sh)
echo b >> docs/d.md; echo c2 >> clients/c.py; echo r > README.md; git add -A; git commit -qm docs
[ "$(bash scripts/ci/image_content.sh)" = "$h0" ] && ok "docs·clients·루트 파일은 해시에 안 든다" || bad "docs·clients 변경이 해시를 바꿨다"
echo b >> backend/a.py; git add -A; git commit -qm code
[ "$(bash scripts/ci/image_content.sh)" != "$h0" ] && ok "backend 변경은 해시를 바꾼다" || bad "backend 변경이 해시에 안 든다"
h1=$(bash scripts/ci/image_content.sh)
echo 'FROM y' > Dockerfile; git add -A; git commit -qm df
[ "$(bash scripts/ci/image_content.sh)" != "$h1" ] && ok "Dockerfile 변경은 해시를 바꾼다" || bad "Dockerfile 변경이 해시에 안 든다"

# 실제 Dockerfile의 COPY 원본이 입력 안에 있다(COPY --from은 다른 단계라 제외)
cd "$here/../.." || exit 1
srcs=$(grep -E '^COPY ' Dockerfile | grep -v -- '--from' | sed -E 's/^COPY +//' | awk '{for(i=1;i<NF;i++)print $i}')
for s in $srcs; do
  case "$s" in backend/*) ok "COPY $s ⊂ backend" ;; *) bad "COPY $s 는 INPUTS 밖이다" ;; esac
done
exit "$fail"
