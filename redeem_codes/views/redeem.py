"""
Redeem-code endpoints of a project.

    POST /api/<slug>/redeem   {"code": "..."}   -> check the app's code against the project's one static server code
    GET  /api/<slug>/status                      -> {"redeem_enabled": bool}  (show / hide the Redeem option)

Both are signed with the Android Keystore device key (enroll first via /api/<slug>/auth/challenge and
/api/<slug>/auth/enroll). The project's redeem code and ON/OFF switch are one row editable in Django admin
(models.RedeemConfig); until that row exists the env values <ID>_REDEEM_CODE / <ID>_REDEEM_ENABLED apply.

/redeem answers, in this order:
    429 too_many_attempts   this device (or IP) has used its wrong guesses in the window (checked first,
                            so a lockout also stops the correct code)
    400 invalid_request     the body is not JSON / `code` is missing or not 1-64 characters (not counted as a guess)
    500 server_error        no redeem code is configured yet
    400 invalid_code        the code does not match (counted as a wrong guess)
    503 redeem_unavailable  the code matches but the switch is OFF (not counted)
    200 {"redeemed": true}  the code matches and the switch is ON

The server keeps no per-user state: the app decides what "redeemed" unlocks and remembers it. The code is compared in
constant time and is never logged or echoed. `make_redeem_views(project)` builds the two view classes of one project.
"""

import hmac
import json
import logging

from django.db.models import F
from django.http import JsonResponse
from django.utils import timezone
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiExample, extend_schema
from rest_framework.views import APIView

from redeem_codes.auth import KeystoreAuthMixin
from redeem_codes.limiter import (
    clear_wrong_guesses,
    locked_out,
    max_wrong_per_device,
    max_wrong_per_ip,
    record_wrong_guess,
    window_seconds,
)
from redeem_codes.models import RedeemConfig, current_config, normalize_code

logger = logging.getLogger(__name__)

MAX_CODE_CHARS = 64


def _error(code, error_type, message):
    return JsonResponse({"error": {"code": code, "type": error_type, "message": message}}, status=code)


def redeem_code(project, request):
    """The whole /redeem decision for `project` (see the module docstring for the order)."""
    if locked_out(project, request):
        response = _error(429, "too_many_attempts", "Too many incorrect attempts. Try again later.")
        response["Retry-After"] = str(window_seconds(project))
        return response

    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, TypeError, RecursionError):
        body = None
    code = body.get("code") if isinstance(body, dict) else None
    if not isinstance(code, str) or not code.strip() or len(code) > MAX_CODE_CHARS:
        return _error(400, "invalid_request", "code is required (1-64 characters).")

    expected, enabled = current_config(project)
    expected = normalize_code(expected)
    if not expected:  # nothing configured yet: our side is not ready
        logger.error("%s redeem called but no redeem code is configured", project.id)
        return _error(500, "server_error", "Server error.")

    device_id = getattr(getattr(request, "redeem_device", None), "id", "")
    matches = hmac.compare_digest(normalize_code(code).encode("utf-8"), expected.encode("utf-8"))
    if not matches:
        record_wrong_guess(project, request)
        logger.info("%s redeem: wrong code device=%s", project.id, device_id)
        return _error(400, "invalid_code", "Invalid redeem code.")

    if not enabled:
        logger.info("%s redeem: correct code but switch is OFF device=%s", project.id, device_id)
        return _error(503, "redeem_unavailable", "Redeeming is currently unavailable.")

    clear_wrong_guesses(project, request)
    try:  # statistics only: never fail a valid redeem because of them
        RedeemConfig.objects.filter(project=project.id).update(
            redeem_count=F("redeem_count") + 1, last_redeemed_at=timezone.now(),
        )
    except Exception:
        logger.exception("%s redeem counter update failed", project.id)
    logger.info("%s redeem: success device=%s", project.id, device_id)
    return JsonResponse({"redeemed": True})


def redeem_status(project):
    code, enabled = current_config(project)
    return JsonResponse({"redeem_enabled": bool(enabled and normalize_code(code))})


def make_redeem_views(project):
    unauthorized = OpenApiExample(
        "Unauthorized",
        value={"error": {"code": 401, "type": "unauthorized", "message": "Signature verification failed."}},
        response_only=True, status_codes=["401"],
    )

    class RedeemView(KeystoreAuthMixin, APIView):
        """POST /api/<slug>/redeem - compare the app's code with the project's static server code."""

        @extend_schema(
            tags=[project.id],
            summary="Redeem the static code (keystore-signed)",
            description=(
                f"{project.name}: the app sends the code the user typed; the server compares it (ignoring case, spaces "
                "and dashes) with this app's one static redeem code (a code of another app never matches). Match and switch "
                "ON -> `200 {\"redeemed\": true}` and the app unlocks what it gives. No match -> `400 invalid_code`. Match "
                "but the switch is OFF -> `503 redeem_unavailable`. A wrong guess counts against the device and the IP; "
                f"past the limit (default {max_wrong_per_device(project)} per device / {max_wrong_per_ip(project)} per IP "
                "per hour) the endpoint answers `429 too_many_attempts` (with `Retry-After`) even for the correct code until "
                "the window expires. Signed with the device key: X-Device-Id, X-Timestamp, X-Nonce and X-Signature "
                f"(scheme {project.scheme})."
            ),
            request={
                "application/json": {
                    "type": "object",
                    "required": ["code"],
                    "properties": {"code": {"type": "string", "maxLength": MAX_CODE_CHARS,
                                            "description": "The code the user typed."}},
                }
            },
            responses={
                200: OpenApiTypes.OBJECT, 400: OpenApiTypes.OBJECT, 401: OpenApiTypes.OBJECT,
                429: OpenApiTypes.OBJECT, 500: OpenApiTypes.OBJECT, 503: OpenApiTypes.OBJECT,
            },
            examples=[
                OpenApiExample("Request", value={"code": "48-253"}, request_only=True),
                OpenApiExample("Redeemed", value={"redeemed": True}, response_only=True, status_codes=["200"]),
                OpenApiExample(
                    "Wrong code",
                    value={"error": {"code": 400, "type": "invalid_code", "message": "Invalid redeem code."}},
                    response_only=True, status_codes=["400"],
                ),
                OpenApiExample(
                    "Malformed request",
                    value={"error": {"code": 400, "type": "invalid_request",
                                     "message": "code is required (1-64 characters)."}},
                    response_only=True, status_codes=["400"],
                ),
                OpenApiExample(
                    "Switch is OFF (code was correct)",
                    value={"error": {"code": 503, "type": "redeem_unavailable",
                                     "message": "Redeeming is currently unavailable."}},
                    response_only=True, status_codes=["503"],
                ),
                OpenApiExample(
                    "Too many wrong guesses",
                    value={"error": {"code": 429, "type": "too_many_attempts",
                                     "message": "Too many incorrect attempts. Try again later."}},
                    response_only=True, status_codes=["429"],
                ),
                unauthorized,
            ],
        )
        def post(self, request):
            return redeem_code(project, request)

    class StatusView(KeystoreAuthMixin, APIView):
        """GET /api/<slug>/status - the ON/OFF switch for the app's Redeem Code option."""

        @extend_schema(
            tags=[project.id],
            summary="Is redeeming available? (show / hide the Redeem option)",
            description=(
                f"{project.name}: returns `{{\"redeem_enabled\": true|false}}`. The app shows the Redeem Code option only "
                "when it is true; when false it shows only the subscription plans. It is false when the switch is OFF and "
                "also when no redeem code is configured yet. Signed with the device key (method GET, empty body)."
            ),
            responses={200: OpenApiTypes.OBJECT, 401: OpenApiTypes.OBJECT},
            examples=[
                OpenApiExample("Enabled", value={"redeem_enabled": True}, response_only=True, status_codes=["200"]),
                OpenApiExample("Disabled", value={"redeem_enabled": False}, response_only=True, status_codes=["200"]),
                unauthorized,
            ],
        )
        def get(self, request):
            return redeem_status(project)

    for cls, name in ((RedeemView, "RedeemView"), (StatusView, "StatusView")):
        cls.project = project
        cls.__name__ = cls.__qualname__ = f"{project.id}{name}"
    return RedeemView, StatusView
