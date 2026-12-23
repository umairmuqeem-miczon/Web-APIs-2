"""
Internal, one-way secret-upsert endpoint that TaskZone calls:

    POST /api/_internal/secrets/upsert
    headers: X-Signature = hex HMAC-SHA256(SECRET_PUSH_SECRET, raw body)
    body:    {"project_key","environment","live","live_files","env","env_files",
              "version","ts","nonce", ...}

Authenticated solely by the shared-secret HMAC over the raw body (no user login;
the backend never calls back to TaskZone), with timestamp + nonce replay
protection. Tier 1 (``live``) is stored envelope-encrypted and served at runtime;
Tier 2 (``env``) is additionally written to the managed env fragment for a
health-gated blue/green re-roll. Disabled (503) until ``SECRET_PUSH_SECRET`` is
configured. The endpoint never returns or logs a secret value.
"""
import base64
import hashlib
import hmac
import json
import time

from django.conf import settings
from django.core.cache import cache
from django.http import JsonResponse
from django.utils import timezone
from rest_framework.views import APIView

from backend_secrets import reroll, store
from backend_secrets.models import BackendSecretApplyState

# Reject a push whose timestamp is further than this from now (seconds).
_REPLAY_WINDOW = 300
_NONCE_CACHE_PREFIX = "secret_push_nonce:"


def _authenticate(request):
    """Return (raw_body, None) when the HMAC is valid, else (None, error_response)."""
    secret = getattr(settings, "SECRET_PUSH_SECRET", "")
    if not secret:
        return None, JsonResponse({"error": "secret push is not configured"}, status=503)
    provided = request.META.get("HTTP_X_SIGNATURE", "")
    expected = hmac.new(secret.encode("utf-8"), request.body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided, expected):
        return None, JsonResponse({"error": "unauthorized"}, status=401)
    return request.body, None


def _replay_ok(data) -> bool:
    """Timestamp within the window AND a nonce not seen before (single-use)."""
    try:
        ts = int(data.get("ts") or 0)
    except (ValueError, TypeError):
        return False
    if abs(time.time() - ts) > _REPLAY_WINDOW:
        return False
    nonce = str(data.get("nonce") or "")
    if not nonce:
        return False
    cache_key = _NONCE_CACHE_PREFIX + nonce
    # add() is atomic: False means the nonce was already used → replay.
    if not cache.add(cache_key, "1", _REPLAY_WINDOW * 2):
        return False
    return True


def _content_hash(live, live_files, env, env_files) -> str:
    canonical = json.dumps(
        {"live": live, "live_files": live_files, "env": env, "env_files": env_files},
        separators=(",", ":"), sort_keys=True, ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SecretUpsertView(APIView):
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

        if not _replay_ok(data):
            return JsonResponse({"error": "stale or replayed request"}, status=401)

        project_key = str(data.get("project_key") or "").strip()
        environment = str(data.get("environment") or "production").strip() or "production"
        if not project_key or len(project_key) > 32:
            return JsonResponse({"error": "project_key is required (<=32 chars)"}, status=400)

        live = data.get("live") or {}
        live_files = data.get("live_files") or {}
        env = data.get("env") or {}
        env_files = data.get("env_files") or {}
        if not all(isinstance(m, dict) for m in (live, live_files, env, env_files)):
            return JsonResponse({"error": "live/live_files/env/env_files must be objects"}, status=400)

        content_hash = _content_hash(live, live_files, env, env_files)
        try:
            version = int(data.get("version") or 0)
        except (ValueError, TypeError):
            version = 0

        # Idempotent re-push: identical content already applied → ack, do nothing.
        state = BackendSecretApplyState.objects.filter(
            project_key=project_key, environment=environment
        ).first()
        if state and state.last_content_hash and state.last_content_hash == content_hash:
            return JsonResponse({
                "ok": True, "project_key": project_key, "status": "nochange",
                "live": 0, "env": 0, "reroll": state.last_reroll or "deferred",
            })

        try:
            text_items = (
                [(str(k), str(v), True) for k, v in live.items()]
                + [(str(k), str(v), False) for k, v in env.items()]
            )
            file_items = (
                [(str(fn), base64.b64decode(b64 or ""), True) for fn, b64 in live_files.items()]
                + [(str(fn), base64.b64decode(b64 or ""), False) for fn, b64 in env_files.items()]
            )
            result = store.apply_secrets(project_key, environment, text_items, file_items)
        except Exception:  # noqa: BLE001 — never echo the payload/values
            return JsonResponse({"error": "failed to store secrets"}, status=500)

        # Tier 2: write the managed env fragment + (optionally) trigger the re-roll.
        reroll_result = "none"
        if env or env_files:
            reroll_result = reroll.apply_tier2(project_key, environment, {str(k): str(v) for k, v in env.items()})

        BackendSecretApplyState.objects.update_or_create(
            project_key=project_key, environment=environment,
            defaults={
                "last_content_hash": content_hash,
                "last_version": version,
                "last_applied_at": timezone.now(),
                "last_reroll": reroll_result,
            },
        )
        return JsonResponse({
            "ok": True, "project_key": project_key, "status": "applied",
            "live": len(live) + len(live_files),
            "env": len(env) + len(env_files),
            "changed": result.get("changed", 0),
            "reroll": reroll_result,
        })
