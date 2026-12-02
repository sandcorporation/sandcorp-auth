#!/usr/bin/env bash
# Called by Jenkins on the oracle agent from the job workspace, which holds ./.env (not in the repo).
#   1) get the image: AUTH_IMAGE set (Jenkins: ghcr.io/sandcorporation/sandcorp-auth:<sha>, built off-host, #68)
#      -> docker pull only, never build on oracle; AUTH_IMAGE unset (make prod-local) -> build locally
#   2) wait until the database answers  3) migrate in a one-off container
#   4) replace web      5) wait for the health check (it round-trips to the database)
#   6) replace the worker (sandcorp-kit `kit_worker`, when the compose file has one), wait for its
#      heartbeat health check, then check /readyz (database, worker heartbeat, Outbox backlog)
# The database is OCI MySQL HeatWave (DB_* in .env), outside compose. `make prod-local` adds a local
# `mysql` service (docker-compose.prod-local.yml); it is started first when present.
# Migrations run while the old web (and the old worker) still run, so destructive schema changes take
# two deploys. The worker is not stopped before the migration: like web it is replaced after it.
set -euo pipefail

if [ ! -f .env ]; then
  echo "워크스페이스에 .env가 없다. .env.example을 보고 만들어 두어야 한다." >&2
  exit 1
fi

compose() { docker compose "$@"; }

# GlitchTip release = 이 이미지의 커밋 sha(#78). compose가 컨테이너 SENTRY_RELEASE로 넘긴다.
# Jenkins(jenkins-shared sandcorpDeploy)는 SANDCORP_IMAGE_SHA로 준다(#84). 둘 다 없으면(make prod-local) 빈 값.
export SENTRY_RELEASE="${SENTRY_RELEASE:-${SANDCORP_IMAGE_SHA:-}}"

wait_healthy() {
  local svc=$1
  for i in $(seq 1 90); do
    local id status
    id=$(compose ps -q "$svc")
    status=$(docker inspect -f '{{.State.Health.Status}}' "$id" 2>/dev/null || echo starting)
    if [ "$status" = "healthy" ]; then
      echo "$svc healthy (${i}회째)"
      return 0
    fi
    sleep 2
  done
  echo "$svc가 healthy가 되지 않았다" >&2
  compose logs --tail 80 "$svc" >&2
  return 1
}

if [ -n "${AUTH_IMAGE:-}" ]; then
  # ghcr 읽기 로그인은 oracle 호스트의 docker 설정에 있다. 빌드하지 않는다.
  echo "== 이미지 pull ($AUTH_IMAGE)"
  docker pull "$AUTH_IMAGE"
  BUILD_FLAG=--no-build
else
  echo "== 이미지 빌드"
  compose build web
  BUILD_FLAG=
fi

if compose config --services | grep -qx mysql; then
  echo "== 로컬 MySQL (prod-local 전용, 이미 떠 있으면 그대로)"
  compose up -d --no-recreate mysql
  wait_healthy mysql
fi

echo "== DB 접속 대기"
# MySQL DDL is not transactional: never start migrate against a database that is not answering.
compose run --rm --no-deps web sh -c '
  for i in $(seq 1 30); do
    python manage.py check --database default >/dev/null 2>&1 && { echo "DB 응답 (${i}회째)"; exit 0; }
    sleep 2
  done
  python manage.py check --database default'

echo "== migrate"
compose run --rm --no-deps web python manage.py migrate --noinput

echo "== web 교체"
# --force-recreate: 새로 빌드한 이미지라도 compose가 "Running"으로 두고 넘어가는 경우가 있었다.
compose up -d $BUILD_FLAG --no-deps --force-recreate web
wait_healthy web

echo "== 헬스 확인"
compose exec -T web python -c "
import os, urllib.request as u
host = os.environ.get('DJANGO_ALLOWED_HOSTS', 'localhost').split(',')[0].strip()
print(u.urlopen(u.Request('http://127.0.0.1:8000/api/health', headers={'Host': host}), timeout=5).read().decode())
"

# 워커(#170): web과 같은 이미지·같은 순서(마이그레이션 뒤)로 바꾼다. 처음 한 번은 worker가 없어 up -d가 만든다.
# compose 파일에 worker가 없는 옛 체크아웃에서는 건너뛴다.
if compose config --services | grep -qx worker; then
  # 워커 이전 이미지(되돌리기)에는 worker_health가 없다. 그 이미지로 워커를 띄우면 auth.webhook
  # 처리기가 없어 대기 중인 웹훅 행을 곧바로 dead로 끝내고 healthcheck도 영영 통과하지 못한다.
  # 그래서 새 이미지로 떠 있던 워커를 내리고 건너뛴다(남은 행은 rollback-export로 옛 표로).
  # 판별은 명령 목록에서 이름을 찾는다. 목록을 못 얻은 것(exec 실패·OOM 등)은 「워커 없는 이미지」가
  # 아니라 배포 실패다. (here-string: pipefail 아래에서 grep -q가 SIGPIPE를 만들지 않게.)
  commands=$(compose exec -T web python manage.py help --commands) || {
    echo "web에서 manage.py 명령 목록을 얻지 못했다 — 워커 지원 여부를 알 수 없어 배포를 멈춘다" >&2
    exit 1
  }
  if grep -qx worker_health <<<"$commands"; then
    echo "== worker 교체"
    compose up -d $BUILD_FLAG --no-deps --force-recreate worker
    wait_healthy worker

    echo "== /readyz 확인 (DB·워커 박동·Outbox 적체)"
    compose exec -T web python -c "
import os, sys, urllib.error, urllib.request as u
host = os.environ.get('DJANGO_ALLOWED_HOSTS', 'localhost').split(',')[0].strip()
try:
    print(u.urlopen(u.Request('http://127.0.0.1:8000/readyz', headers={'Host': host}), timeout=5).read().decode())
except urllib.error.HTTPError as e:  # 503: which check is bad is in the body
    print('/readyz', e.code, e.read().decode(), file=sys.stderr)
    sys.exit(1)
"
  else
    echo "== 이 이미지에는 worker가 없다(되돌리기) — 실행 중인 worker를 내린다"
    compose stop worker || true
    compose rm -f worker || true
    echo "Outbox에 남은 웹훅은 새 이미지로 'webhooks rollback-export'를 돌려 옛 표로 옮긴다(docs/operations.md 11절)." >&2
  fi
fi
compose ps
docker image prune -f --filter label=com.docker.compose.project=${COMPOSE_PROJECT_NAME:-sandcorp-auth} >/dev/null || true
if [ -n "${AUTH_IMAGE:-}" ]; then
  # 최신 3개만 남긴다(되돌리기용). 쓰고 있는 이미지는 docker가 지우지 않는다.
  repo="${AUTH_IMAGE%:*}"
  docker images "$repo" --format '{{.Repository}}:{{.Tag}}' | tail -n +4 | xargs -r docker rmi >/dev/null 2>&1 || true
fi
