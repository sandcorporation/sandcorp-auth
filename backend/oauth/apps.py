from django.apps import AppConfig


class OauthConfig(AppConfig):
    name = "oauth"
    verbose_name = "OAuth 인가"

    def ready(self) -> None:
        # The kit's Outbox only takes handlers while apps are loading (`sandcorp_kit.core` is
        # listed before this app, so its registry exists). Webhooks: services.webhook_outbox.
        from sandcorp_kit.core import outbox

        from services.webhook_outbox import AuthWebhookHandler
        from services.webhooks import OUTBOX_TOPIC

        outbox.register(OUTBOX_TOPIC, AuthWebhookHandler())
