from django.apps import AppConfig


class RedeemCodesConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "redeem_codes"
    verbose_name = "Redeem codes"

    def ready(self):
        from . import checks  # noqa: F401  (registers the redeem-code system check)
