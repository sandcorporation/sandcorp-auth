#!/usr/bin/env bash
# 마이그레이션이 끝난 시험 DB를 덤프로 캐시해 복원한다(A3, #205). MySQL엔 템플릿 DB 복제가 없어 덤프를 쓴다.
#   test_db.sh build <덤프>  비운 시험 DB에 마이그레이션을 적용하고 덤프 파일로 남긴다(캐시 저장 앞 단계)
#   test_db.sh load  <덤프>  덤프를 시험 DB로 올린다 — 뒤이은 pytest는 `--reuse-db`로 마이그레이션을 건너뛴다
# 사전: `docker compose -f docker-compose.yml -f docker-compose.ci.yml up -d --wait db` 가 끝났고(127.0.0.1:15444),
#   백엔드 의존성이 설치돼 있다. 앱 계정이 가진 권한(test_sandcorp_auth% 이름)만 쓴다.
# 캐시 키는 마이그레이션·잠금 파일·시험 설정의 해시(pr-check.yml) — 덤프는 그 입력으로만 결정된다.
set -euo pipefail
mode="${1:?build|load}"
dump="${2:?덤프 경로}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/../.."
db=test_sandcorp_auth
compose=(docker compose -f "$root/docker-compose.yml" -f "$root/docker-compose.ci.yml")
sql() { "${compose[@]}" exec -T db mysql -usandcorp_auth -psandcorp_auth --default-character-set=utf8mb4 "$@" 2> /dev/null; }

recreate() {
  sql -e "DROP DATABASE IF EXISTS $db; CREATE DATABASE $db CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs"
}

case "$mode" in
  build)
    recreate
    (cd "$root/backend" && DB_NAME="$db" DJANGO_SETTINGS_MODULE=config.test_settings DB_PORT="${DB_PORT:-15444}" \
      uv run --no-sync python manage.py migrate --noinput > /dev/null)
    "${compose[@]}" exec -T db mysqldump -usandcorp_auth -psandcorp_auth --default-character-set=utf8mb4 \
      --skip-lock-tables --no-tablespaces --skip-comments --set-gtid-purged=OFF "$db" 2> /dev/null > "$dump"
    [ -s "$dump" ] || { echo "test_db: 덤프가 비었다" >&2; exit 1; }
    ;;
  load)
    [ -s "$dump" ] || { echo "test_db: 덤프가 없다: $dump" >&2; exit 1; }
    recreate
    sql "$db" < "$dump"
    ;;
  *)
    echo "사용: test_db.sh build|load <덤프>" >&2
    exit 2
    ;;
esac
