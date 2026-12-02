from django.conf import settings
from django.contrib import admin
from django.urls import include, path

from accounts.views import admin_login_redirect, logout_view
from core.api import api

handler403 = "accounts.views.forbidden"
handler404 = "accounts.views.not_found"
handler500 = "accounts.views.server_error"

urlpatterns = [
    # Before admin.site.urls so it shadows the admin's own login screen.
    path(settings.ADMIN_PATH + "login/", admin_login_redirect),
    # The admin's logout is ours too: the login screen with 「로그아웃했습니다」 (#152).
    path(settings.ADMIN_PATH + "logout/", logout_view, name="admin_logout"),
    path(settings.ADMIN_PATH, admin.site.urls),
    path("api/", api.urls),
    # The kit's /healthz (process) and /readyz (database, worker heartbeat, Outbox backlog) —
    # the deploy script's check after the worker is replaced (#170). The `web` container's own
    # health check stays /api/health.
    path("", include("sandcorp_kit.core.urls")),
    path("", include("accounts.urls")),
    path("", include("oauth.urls")),
]
