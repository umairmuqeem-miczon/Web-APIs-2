from django.apps import AppConfig


class BackendSecretsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "backend_secrets"
    verbose_name = "Backend secrets (envelope store)"
