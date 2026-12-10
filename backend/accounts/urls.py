from django.urls import path

from accounts import passkey_views, social_views, terms_views, views

app_name = "accounts"

urlpatterns = [
    path("", views.home_view, name="home"),
    path("login", views.login_view, name="login"),
    path("login/totp", views.login_totp_view, name="login_totp"),
    # Before `login/<provider>`: the passkey sign-in is not a social provider.
    path("login/passkey/options", passkey_views.login_options, name="passkey_login_options"),
    path("login/passkey/verify", passkey_views.login_verify, name="passkey_login_verify"),
    path("login/<str:provider>", social_views.social_start, name="social_start"),
    path("login/<str:provider>/callback", social_views.social_callback, name="social_callback"),
    path("signup/confirm", social_views.signup_confirm, name="signup_confirm"),
    path("terms", terms_views.terms, name="terms"),
    path("account", social_views.account, name="account"),
    # The old address of the same page (#36), kept so links and bookmarks still work.
    path("account/identities", social_views.account, name="identities"),
    path(
        "account/passkeys/options", passkey_views.register_options, name="passkey_register_options"
    ),
    path("account/passkeys", passkey_views.register_finish, name="passkey_register"),
    path("account/passkeys/<int:passkey_id>/rename", passkey_views.rename, name="passkey_rename"),
    path("account/passkeys/<int:passkey_id>/remove", passkey_views.remove, name="passkey_remove"),
    path("account/withdraw", social_views.withdraw, name="withdraw"),
    path("account/email", social_views.set_email, name="account_email"),
    path("account/apps/<int:client_pk>/disconnect", social_views.disconnect, name="app_disconnect"),
    path("account/identities/link/<str:provider>", social_views.link_start, name="identity_link"),
    path(
        "account/identities/<int:identity_id>/unlink",
        social_views.unlink,
        name="identity_unlink",
    ),
    path("totp/setup", views.totp_setup_view, name="totp_setup"),
    path("logout", views.logout_view, name="logout"),
]
