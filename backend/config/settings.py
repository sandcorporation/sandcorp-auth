"""Django settings. Every deploy-specific value comes from the environment (see /.env.example)."""

import os
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent.parent


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_list(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in env(name, default).split(",") if item.strip()]


DEBUG = env("DJANGO_DEBUG", "0") == "1"
SECRET_KEY = env("DJANGO_SECRET_KEY") or ("dev-insecure-key" if DEBUG else "")
if not SECRET_KEY:
    raise RuntimeError("DJANGO_SECRET_KEY is required when DJANGO_DEBUG is not 1")

ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")
# NPMplus terminates TLS and forwards X-Forwarded-Proto.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # sandcorp-kit (#164): core only — the auth server itself (tokens, accounts, throttling)
    # stays this app's own. Single-tenant: one `default` tenant row, created on migrate.
    "sandcorp_kit.core",
    "sandcorp_kit.jobs",  # after core; its runner is a step of `kit_worker` (#167)
    "core",
    "accounts",
    "oauth",
    "audit",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "accounts.middleware.TotpEnrollmentMiddleware",
    "accounts.middleware.OwnerStepUpMiddleware",
    "accounts.middleware.MethodNotAllowedPageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

# MySQL (OCI HeatWave in production, `make db` locally; ADR 0002). Django's MySQL backend opens
# sessions at READ COMMITTED: keep it — REPEATABLE READ's gap locks deadlock the "lock a row that
# may not exist yet" paths (signing key create, throttle counters).
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "NAME": env("DB_NAME", "sandcorp_auth"),
        "USER": env("DB_USER", "sandcorp_auth"),
        "PASSWORD": env("DB_PASSWORD", "sandcorp_auth"),
        "HOST": env("DB_HOST", "127.0.0.1"),
        "PORT": env("DB_PORT", "3306"),
        "CONN_MAX_AGE": 60,
        "CONN_HEALTH_CHECKS": True,
        "OPTIONS": {"charset": "utf8mb4"},
        "TEST": {"CHARSET": "utf8mb4", "COLLATION": "utf8mb4_0900_as_cs"},
    }
}

# W003: unique CharField over 255 chars. The one such field, Client.client_id (2048), is an
# ascii_bin column (2048 bytes), inside the 3072-byte index limit.
SILENCED_SYSTEM_CHECKS = ["mysql.W003"]

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# sandcorp-kit (django/ package of github.com/sandcorporation/sandcorp-kit). Only the core
# module is on; /healthz and /readyz are routed in config/urls.py (#170). `AUDIT.IP_STORAGE` is
# read only by `sandcorp_kit.audit.ip.store`, which `services/audit.py` calls for a member's
# events (#173); the `kit_audit` app itself stays off.
SANDCORP_KIT = {"TENANCY": "single", "AUDIT": {"IP_STORAGE": "truncate"}}
# The kit's system check `kit_core.E141` wants the default mail connection to be its guard. This
# server sends no mail; the guard wraps Django's default SMTP backend
# (`SANDCORP_KIT["EMAIL_BACKEND"]`).
MAILERS = {"default": {"BACKEND": "sandcorp_kit.core.mail.GuardedBackend"}}

LANGUAGE_CODE = "ko-kr"
TIME_ZONE = "Asia/Seoul"
USE_I18N = True
USE_TZ = True

# The service's absolute base URL; later the JWT `iss`.
SITE_URL = env("SITE_URL", "https://auth.sandcorp.co.kr").rstrip("/")

# Passkeys (#210): the relying party id (a registrable domain suffix of the site's host) and the
# one origin a response may come from. Either left empty comes from `SITE_URL`. A passkey is
# bound to the rp id: changing it later makes every registered passkey unusable.
WEBAUTHN_RP_ID = env("WEBAUTHN_RP_ID") or (urlsplit(SITE_URL).hostname or "")
WEBAUTHN_ORIGIN = env("WEBAUTHN_ORIGIN").rstrip("/") or (
    f"{urlsplit(SITE_URL).scheme}://{urlsplit(SITE_URL).netloc}"
)

# Social login (#36). A provider with an empty id or secret is off: no button, its routes 404.
# Callback URIs to register: SITE_URL + /login/google/callback, /login/kakao/callback,
# /login/github/callback.
GOOGLE_CLIENT_ID = env("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = env("GOOGLE_CLIENT_SECRET")
KAKAO_CLIENT_ID = env("KAKAO_CLIENT_ID")  # Kakao "REST API key"
KAKAO_CLIENT_SECRET = env("KAKAO_CLIENT_SECRET")
GITHUB_CLIENT_ID = env("GITHUB_CLIENT_ID")  # GitHub OAuth App
GITHUB_CLIENT_SECRET = env("GITHUB_CLIENT_SECRET")
# The old Fernet key (#186). Nothing at runtime needs it: stored secrets are sealed with the kit's
# key bundle below. Only the data migrations that sealed them (`accounts.0009`, `oauth.0017`) read
# it, and only on a database that still has rows with no sealed value.
SIGNING_KEY_ENCRYPTION_KEY = env("SIGNING_KEY_ENCRYPTION_KEY")
# sandcorp-kit's key bundle for `EncryptedField` (#171): `KIT_ENCRYPTION_KEYS` (`kid:key`, the first
# key writes) and `KIT_BLIND_INDEX_KEY` (`id:key`; the kit wants it even though no blind index is
# used). The kit reads both from the environment itself; this only refuses to start without them.
# Local development (DJANGO_DEBUG=1) gets throwaway keys.
if not (env("KIT_ENCRYPTION_KEYS") and env("KIT_BLIND_INDEX_KEY")):
    if not DEBUG:
        raise RuntimeError(
            "KIT_ENCRYPTION_KEYS and KIT_BLIND_INDEX_KEY are required when DJANGO_DEBUG is not 1"
        )
    os.environ.setdefault(
        "KIT_ENCRYPTION_KEYS", "local:ZGV2LW9ubHkta2l0LWVuY3J5cHRpb24ta2V5LTMyYnk"
    )
    os.environ.setdefault(
        "KIT_BLIND_INDEX_KEY", "local:ZGV2LW9ubHkta2l0LWJsaW5kLWluZGV4LWtleS0zMmI"
    )
# Access token lifetime; a rotated-out signing key stays in the JWKS this long.
ACCESS_TOKEN_LIFETIME = timedelta(minutes=10)
AUTHORIZATION_CODE_LIFETIME = timedelta(minutes=5)
REFRESH_TOKEN_LIFETIME = timedelta(days=90)
# A refresh token rotated this recently that comes back from its client is a concurrent
# refresh (tabs, retries), not reuse: it gets the same successor again (oauth.tokens).
REFRESH_TOKEN_REUSE_GRACE = timedelta(seconds=int(env("REFRESH_TOKEN_REUSE_GRACE_SECONDS", "30")))

# Owner login (accounts app). Django `login()` happens only after password + TOTP.
LOGIN_URL = "/login"
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
]
# One owner, one login: the session lasts SESSION_AGE_SECONDS (default 7 days) from the
# login, survives closing the browser (persistent cookie), and activity does not extend it
# (SESSION_SAVE_EVERY_REQUEST stays False). Password change / TOTP reset still end it.
SESSION_COOKIE_AGE = int(env("SESSION_AGE_SECONDS", str(7 * 24 * 60 * 60)))
SESSION_EXPIRE_AT_BROWSER_CLOSE = False
SESSION_SAVE_EVERY_REQUEST = False
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_FAILURE_VIEW = "accounts.views.csrf_failure"

# Security headers (production = DJANGO_DEBUG not 1). NPMplus terminates TLS and redirects
# http -> https, so SECURE_SSL_REDIRECT stays off: the compose/deploy health checks call
# http://127.0.0.1:8000/api/health inside the container and would get a 301 otherwise.
# HSTS covers auth.sandcorp.co.kr only (no subdomains, no preload list).
SECURE_SSL_REDIRECT = False
SECURE_HSTS_SECONDS = 0 if DEBUG else 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_HSTS_PRELOAD = False
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

# Request limiting (services/throttle.py): per rule name, `limit` failures within
# `window_seconds` block the key for `block_seconds`.
THROTTLE: dict[str, dict[str, int | str]] = {
    # Login failures per IP: 5 in 15 minutes block that address for 15 minutes.
    "login": {"limit": 5, "window_seconds": 15 * 60, "block_seconds": 15 * 60},
    # Dynamic client registration: every request counts, 10 per hour per IP.
    "register": {"limit": 10, "window_seconds": 3600, "block_seconds": 3600},
    # Token endpoint: every request counts, 60 per minute per IP.
    "token": {"limit": 60, "window_seconds": 60, "block_seconds": 60},
    # Login failures per account: no lock (anyone knows the username), only a growing delay
    # of 1, 2, 4 ... up to 60 seconds; forgotten after 15 minutes without a failure.
    "login_account": {"mode": "backoff", "max_delay_seconds": 60, "window_seconds": 15 * 60},
}


def trusted_proxy_count(raw: str) -> int:
    """`TRUST_X_FORWARDED_FOR`: how many proxies in front append to X-Forwarded-For. The caller's
    address is the entry that many places from the right (`core.http.client_ip`). `true`/`yes`
    read as 1, `false`/`no`/empty/anything else as 0 (REMOTE_ADDR only)."""
    value = raw.strip().lower()
    if value in {"true", "yes", "on"}:
        return 1
    if value.isdigit():
        return int(value)
    return 0


# One proxy in front (the default). Set 0 when the app is reached directly.
TRUST_X_FORWARDED_FOR = trusted_proxy_count(env("TRUST_X_FORWARDED_FOR", "1"))

# Django admin lives on a hard-to-guess path in production.
ADMIN_PATH = env("DJANGO_ADMIN_PATH", "admin/").strip("/") + "/"

# Static files: whitenoise serves the collectstatic output (Django admin).
STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]  # sandcorp-design CSS (make sync-design)
STATIC_ROOT = Path(env("DJANGO_STATIC_ROOT", str(BASE_DIR / "staticfiles")))
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedStaticFilesStorage"},
}

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": env("DJANGO_LOG_LEVEL", "INFO")},
}

# Errors go to our GlitchTip (project auth-backend) only when SENTRY_DSN is set (production).
# Scrubbing and noise rules: core/observability.py; env: docs/operations.md section 12.
from core.observability import configure_sentry  # noqa: E402

configure_sentry()
