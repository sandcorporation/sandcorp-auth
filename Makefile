# 한 줄 명령 모음. 자세한 것은 CLAUDE.md 「명령」 절.
.PHONY: db test lint ci-lint workflow-lint migrations-check typecheck check authkit-test authkit-lint authkit-typecheck dev-backend dev-worker prod-local prod-local-down sync-design sync-kit-vectors

db:  ## 로컬 시험·개발용 MySQL 26.10 (127.0.0.1:15444, 프로젝트 sandcorp-auth-dev)
	# --no-recreate: 워크트리마다 init SQL 마운트 경로가 달라 공용 컨테이너를 다시 만들지 않게.
	docker compose up -d --wait --no-recreate db

TEST_CPU_LIMIT ?= 1.0
export TEST_CPU_LIMIT

# PYTEST_ARGS: CI가 `--assert=plain --random-order --junitxml=…` 같은 인자를 얹는다(pr-check.yml).
test: db authkit-test
	cd backend && uv run pytest $(PYTEST_ARGS)

lint: authkit-lint ci-lint
	cd backend && uv run ruff format --check . && uv run ruff check .

# CI 설정·시험 코드 정적 검사(#205): 고정 대기(C1)·실제 시계(C4)·잡 timeout(E4)·시험 쪼개기 금지(F6). 의존성 없는 python3.
ci-lint:
	python3 scripts/ci/check_tests.py waits
	python3 scripts/ci/check_tests.py clock
	python3 scripts/ci/check_timeouts.py
	python3 scripts/ci/split_lint.py
	bash scripts/ci/pinned_images.sh

# 마이그레이션 누락·충돌 검사(F7, #205): 모델이 바뀌었는데 마이그레이션이 없거나 갈래가 둘이면 실패.
migrations-check:
	cd backend && DJANGO_SETTINGS_MODULE=config.test_settings DB_PORT=$${DB_PORT:-15444} uv run python manage.py makemigrations --check --dry-run

# 워크플로 파일 검사(F9, #205). 고정 판 actionlint를 받아 쓴다(Linux). CI는 ci_static.sh가 시험과 겹쳐 돌린다.
workflow-lint:
	bash scripts/ci/actionlint.sh

typecheck: authkit-typecheck
	cd backend && uv run mypy .

# 자원 서버 공용 패키지 sandcorp-authkit(clients/python, #54). DB가 필요 없다.
authkit-test:
	cd clients/python && uv run pytest

authkit-lint:
	cd clients/python && uv run ruff format --check . && uv run ruff check .

authkit-typecheck:
	cd clients/python && uv run mypy

check: lint typecheck test

dev-backend: db  ## http://localhost:8000 
	cd backend && DB_PORT=15444 DJANGO_DEBUG=1 uv run python manage.py migrate --noinput
	cd backend && DB_PORT=15444 DJANGO_DEBUG=1 uv run python manage.py runserver 8000

# 키트 워커(Outbox·주기 작업, #170)를 개발 서버 옆에서 돌린다. 한 바퀴만: `... manage.py kit_worker --once`
dev-worker: db
	cd backend && DB_PORT=15444 DJANGO_DEBUG=1 uv run python manage.py kit_worker

# sandcorp-design dist CSS와 마크(assets/mark*.svg)를 받아 backend/static/design/로 복사한다(커밋 대상). 예: make sync-design VERSION=v0.3.2
sync-design:
	@test -n "$(VERSION)" || { echo "VERSION=vX.Y.Z 필요"; exit 1; }
	mkdir -p backend/static/design
	curl -fsSL https://raw.githubusercontent.com/sandcorporation/sandcorp-design/$(VERSION)/dist/sandcorp.css -o backend/static/design/sandcorp.css
	for f in mark.svg mark-dark.svg; do curl -fsSL https://raw.githubusercontent.com/sandcorporation/sandcorp-design/$(VERSION)/assets/$$f -o backend/static/design/$$f; done
	echo "$(VERSION)" > backend/static/design/VERSION

# 운영 compose를 로컬에서 띄워 본다(.env 필요: cp .env.example .env 후 값 채우기, ALLOWED_HOSTS에 localhost 포함).
# deploy/deploy.sh와 같은 순서(빌드 → DB 대기 → migrate → web)로 띄운다. DB는 docker-compose.prod-local.yml의
# 로컬 MySQL(운영은 OCI HeatWave). http://127.0.0.1:18093
prod-local:
	COMPOSE_PROJECT_NAME=sandcorp-auth-local COMPOSE_FILE=docker-compose.prod.yml:docker-compose.prod-local.yml bash deploy/deploy.sh

prod-local-down:
	docker compose -p sandcorp-auth-local -f docker-compose.prod.yml -f docker-compose.prod-local.yml down -v

# sandcorp-kit 계약 벡터(spec/vectors/auth)를 backend/tests/fixtures/kit_vectors/로 복사한다(커밋 대상, #168).
# KIT_SHA는 backend/pyproject.toml의 키트 고정과 같은 전체 커밋. 예: make sync-kit-vectors KIT_SHA=4569799c855e66d2794e8e1608a2bd703acafc92
sync-kit-vectors:
	@test -n "$(KIT_SHA)" || { echo "KIT_SHA=<전체 40자 커밋> 필요"; exit 1; }
	scripts/sync_kit_vectors.sh $(KIT_SHA)
