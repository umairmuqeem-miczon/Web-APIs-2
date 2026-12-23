"""
Internal, one-way sync endpoint that TaskZone calls to register / update a
managed redeem project:

    POST /api/_internal/promo/upsert
    headers: X-Signature = hex HMAC-SHA256(PROMO_SYNC_SECRET, raw body)
    body:    {"project_key","slug","scheme","name","code","enabled"}

Authenticated only by the shared secret HMAC over the raw body — there is no
user login and the engine never calls back to TaskZone. Disabled (503) until
``PROMO_SYNC_SECRET`` is configured.
"""
import hashlib
import hmac
import json

from django.conf import settings
from django.db import IntegrityError
from django.http import JsonResponse
from rest_framework.views import APIView

from redeem_codes.models import (
    ManagedRedeemProject,
    RedeemConfig,
    code_problem,
    normalize_code,
)


def _authenticate(request):
    """Return (raw_body, None) when the HMAC is valid, else (None, error_response)."""
    secret = getattr(settings, "PROMO_SYNC_SECRET", "")
    if not secret:
        return None, JsonResponse({"error": "promo sync is not configured"}, status=503)
    provided = request.META.get("HTTP_X_SIGNATURE", "")
    expected = hmac.new(secret.encode("utf-8"), request.body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided, expected):
        return None, JsonResponse({"error": "unauthorized"}, status=401)
    return request.body, None


class PromoUpsertView(APIView):
    authentication_classes = []
    permission_classes = []

    def post(self, request):
        raw, error = _authenticate(request)
        if error is not None:
            return error

        try:
            data = json.loads(raw or b"{}")
        except (ValueError, TypeError):
            return JsonResponse({"error": "invalid JSON"}, status=400)
        if not isinstance(data, dict):
            return JsonResponse({"error": "invalid JSON"}, status=400)

        project_key = str(data.get("project_key") or "").strip()
        slug = str(data.get("slug") or "").strip()
        scheme = str(data.get("scheme") or "").strip().upper()
        name = str(data.get("name") or "").strip()[:255]
        code = normalize_code(data.get("code") or "")
        enabled = bool(data.get("enabled"))

        if not project_key or not slug or not scheme:
            return JsonResponse({"error": "project_key, slug and scheme are required"}, status=400)
        if len(project_key) > 16 or len(slug) > 120 or len(scheme) > 16:
            return JsonResponse({"error": "project_key/slug/scheme too long"}, status=400)
        problem = code_problem(code)
        if problem:
            return JsonResponse({"error": problem}, status=400)

        try:
            ManagedRedeemProject.objects.update_or_create(
                project_key=project_key,
                defaults={"slug": slug, "scheme": scheme, "name": name, "active": True},
            )
            cfg, _ = RedeemConfig.objects.get_or_create(project=project_key)
            cfg.code = code          # RedeemConfig.save() re-validates + normalizes
            cfg.enabled = enabled
            cfg.save()
        except IntegrityError:
            # slug or scheme already belongs to a different project_key
            return JsonResponse({"error": "slug or scheme already in use by another project"}, status=409)

        return JsonResponse({"ok": True, "project_key": project_key, "slug": slug})
