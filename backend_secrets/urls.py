"""Internal secret-upsert route. Mounted in core/urls.py before the catch-alls."""
from django.urls import path

from backend_secrets.views import SecretUpsertView

urlpatterns = [
    path("api/_internal/secrets/upsert", SecretUpsertView.as_view(), name="secret-internal-upsert"),
]
