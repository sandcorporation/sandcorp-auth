# One image: Django static files (admin) are collected at build time and served by whitenoise.
# Production linux/arm64 images are built and published by GitHub Actions; Jenkins deployment only pulls them. Also builds on x86 for local checks.

# mysqlclient has no Linux wheel: build it against the MariaDB Connector/C headers in a builder
# stage, and ship only the shared library (libmariadb3) in the runtime image. git is for the
# public sandcorp-kit dependency (https, no credentials; runtime image does not get it).
FROM public.ecr.aws/docker/library/python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.9@sha256:8b940d3a9d65bed080436972241af2e21c84b5e8c9193f7014ed71479ee795ff /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential git pkg-config default-libmysqlclient-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app/backend
COPY backend/pyproject.toml backend/uv.lock backend/.python-version ./
RUN uv sync --frozen --no-dev --no-install-project

FROM public.ecr.aws/docker/library/python:3.14-slim@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604 AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends libmariadb3 \
 && rm -rf /var/lib/apt/lists/*
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
COPY --from=build /opt/venv /opt/venv
WORKDIR /app/backend
COPY backend/ ./
RUN DJANGO_SECRET_KEY=collectstatic-only KIT_ENCRYPTION_KEYS=collectstatic-only KIT_BLIND_INDEX_KEY=collectstatic-only python manage.py collectstatic --noinput \
 && useradd --uid 1000 --create-home app
USER app
EXPOSE 8000
CMD ["sh", "-c", "exec gunicorn config.wsgi:application --bind 0.0.0.0:8000 --workers ${GUNICORN_WORKERS:-2} --timeout 30 --access-logfile - --access-logformat '%(h)s %(l)s %(u)s %(t)s \"%(m)s %(U)s %(H)s\" %(s)s %(b)s \"%(a)s\"'"]
