#!/usr/bin/env bash
# 이미지 내용 해시(B8, #205): 이미지에 들어가는 입력의 해시를 찍는다. 같은 해시면 이미지 층이 같다.
# 입력 = Dockerfile이 읽는 것 전부: Dockerfile·.dockerignore·backend/ (COPY backend/…, docs·clients는 .dockerignore로 제외).
# Dockerfile이 읽는 곳을 더하면 아래 INPUTS에도 더한다(시험 image_content_test.sh가 Dockerfile의 COPY 원본을 대조한다).
# 사용: image_content.sh  (저장소 루트의 체크아웃에서)
set -euo pipefail
INPUTS=(Dockerfile .dockerignore backend)
cd "$(git rev-parse --show-toplevel)"
git ls-files -s -- "${INPUTS[@]}" | sha256sum | cut -c1-32
