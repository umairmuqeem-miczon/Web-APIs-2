"""
VDM00138 (Video Downloader App - Mesh) attestation: POST /ai/138/attest.

    body: { "install_id": "...", "nonce": "...", "integrity_token": "..." }
    ->    { "access_token": "...", "session_key": "...", "expires_in": 600, "tier": "allow" }

The one public VDM00138 route (it bootstraps auth, so it cannot require a bearer). It is IP-rate-limited, refuses
a replayed (install_id, nonce) pair, verifies the Play Integrity token bound to the install through requestHash
(vdm00138_play_integrity.py) and mints a short-lived bearer (vdm00138_auth.py).

A device that fails the Google check is not blocked outright (same design as ACD00308 and Genora 326):
  * a device-QUALITY failure (uncertified, unlicensed, unrecognised build, emulator) gets the LIMITED floor: a
    small per-install daily cap on the music routes, and only a bounded number of NEW failing devices per network per
    day (429 floor_ip_cap past it, never a device 403);
  * "could not verify right now" (Google error, outage, stale token) is a retryable status, default 425;
  * only a request-AUTHENTICITY failure (tamper, proxy, wrong package, hash mismatch) is a hard 403.
"""

import json
import logging

from django.conf import settings
from django.core.cache import cache
from django.http import HttpResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiExample, extend_schema
from rest_framework.views import APIView

from . import vdm00138_play_integrity as play_integrity
from . import vdm00138_floor
from . import v2_security as v2
from .vdm00138_auth import VDM00138JsonErrorsMixin, mint_access_token
from .v2_views import _ip_rate_limited
from .views import backend_error

logger = logging.getLogger(__name__)

SWAGGER_TAG = "VDM00138"
MAX_ATTEST_BODY_BYTES = 64 * 1024   # an integrity token is a few KB


def _json(payload, status):
    return HttpResponse(json.dumps(payload), status=status, content_type="application/json")


def _limited_token(install_id, reason):
    """LIMITED-floor bearer plus the verdict reason and, when one applies, Google's own fix-it dialog code.

    Both limited outcomes funnel through here: a device-quality BLOCK softened to the floor (no_device_integrity,
    unlicensed, unrecognized_app) and a direct LIMITED verdict (basic / virtual integrity). `reason` tells the app
    why it is limited; `remediation` is omitted when no dialog can help (emulators, debug builds)."""
    token = mint_access_token(install_id, play_integrity.Tier.LIMITED)
    token["reason"] = reason
    remediation = play_integrity.remediation_for(reason)
    if remediation:
        token["remediation"] = remediation
    return token


def _consume_attest_nonce(install_id, nonce):
    """Single-use guard for an (install_id, nonce) pair, so one captured token cannot mint several bearers inside
    its freshness window. cache.add is atomic. Fails open if the cache is down (availability): the requestHash
    binding and the freshness check still stand."""
    tolerance = play_integrity.timestamp_tolerance_seconds()
    try:
        return bool(cache.add(f"vdm00138:attest_nonce:{install_id}:{nonce}", 1, timeout=max(tolerance * 2, 600)))
    except Exception:
        logger.exception("vdm00138 attest nonce accounting failed")
        return True


@extend_schema(
    tags=[SWAGGER_TAG],
    summary="Attest (Google Play Integrity) and get a bearer token",
    description=(
        "Bootstrap for the Video Downloader App - Mesh (VDM00138) Play Integrity flow; no auth, it creates auth. The app "
        "sends its install_id, a fresh single-use nonce and the Google Play Integrity token (a Standard request "
        "with requestHash = SHA256(\"install_id:nonce\")). The server verifies it with Google and returns a bearer "
        "`access_token` (10 minutes) and a one-time `session_key`. Send `Authorization: Bearer <access_token>` plus "
        "`X-Sig-Timestamp`, `X-Sig-Nonce` and `X-Signature` (HMAC-SHA256 keyed with `session_key`) on every "
        "other `/ai/138/` call; the raw query string is part of the signature (see the integration guide). IP rate-limited; the (install_id, nonce) pair is single-use.\n\n"
        "A device that fails the check is NOT blocked: it gets `tier: \"limited\"` (a small per-install daily "
        "limit on the music routes; `reason` says why and `remediation` is Google's own dialog code when one can help). Only a new failing device beyond the "
        "per-network daily limit is refused, with 429 `floor_ip_cap`. 425 = could not verify right now, retry with "
        "backoff and do not show a device error. 403 = the request itself failed authenticity (tamper, proxy), "
        "not retryable."
    ),
    request=OpenApiTypes.OBJECT,
    responses={
        200: OpenApiTypes.OBJECT, 400: OpenApiTypes.OBJECT, 403: OpenApiTypes.OBJECT, 409: OpenApiTypes.OBJECT,
        413: OpenApiTypes.OBJECT, 425: OpenApiTypes.OBJECT, 429: OpenApiTypes.OBJECT,
    },
    examples=[
        OpenApiExample(
            "Request", request_only=True,
            value={"install_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4", "nonce": "f9c2-7788-aa31-...",
                   "integrity_token": "<Play Integrity token from the device>"},
        ),
        OpenApiExample(
            "Success (allow)", response_only=True, status_codes=["200"],
            value={"access_token": "xnG3...", "session_key": "9f8c...64 hex characters, returned only here",
                   "expires_in": 600, "tier": "allow"},
        ),
        OpenApiExample(
            "Limited floor (device did not pass the check)", response_only=True, status_codes=["200"],
            description=(
                "A device-quality failure (uncertified, unlicensed, unrecognised build, emulator) is not blocked: "
                "it gets a small per-install daily limit on the music routes. `reason` says why; `remediation` "
                "(GET_LICENSED / GET_INTEGRITY) is present only when Google's fix-it dialog can help, and is "
                "omitted for emulators, debug builds and passing devices."
            ),
            value={"access_token": "xnG3...", "session_key": "…", "expires_in": 600,
                   "tier": "limited", "reason": "unlicensed", "remediation": "GET_LICENSED"},
        ),
        OpenApiExample(
            "Invalid install_id", response_only=True, status_codes=["400"],
            value={"error": {"code": 400, "type": "invalid_request",
                             "message": "install_id is required (8-128 chars, [A-Za-z0-9_-])."}},
        ),
        OpenApiExample(
            "Request failed authenticity (tamper / proxy)", response_only=True, status_codes=["403"],
            value={"error": {"code": 403, "type": "integrity_failed",
                             "message": "Device failed integrity verification.",
                             "reason": "request_hash_mismatch", "retryable": False}},
        ),
        OpenApiExample(
            "Replayed nonce", response_only=True, status_codes=["409"],
            value={"error": {"code": 409, "type": "replayed_nonce",
                             "message": "This attestation nonce has already been used; generate a fresh one."}},
        ),
        OpenApiExample(
            "Could not verify right now", response_only=True, status_codes=["425"],
            description=(
                "The server could not verify with Google right now (decode error, outage, daily decode budget "
                "used up, stale token). Not a device failure: retry with backoff and do not show a device "
                "error. The status is 425 by default (VDM00138_INTEGRITY_UNAVAILABLE_STATUS), distinct from 503 "
                "and 403."
            ),
            value={"error": {"code": 425, "type": "integrity_unavailable",
                             "message": "Couldn't verify your device right now. Please try again.",
                             "reason": "decode_error", "retryable": True}},
        ),
        OpenApiExample(
            "Too many requests", response_only=True, status_codes=["429"],
            value={"error": {"code": 429, "type": "rate_limit_exceeded", "message": "Too many requests."}},
        ),
        OpenApiExample(
            "Too many new devices from this network", response_only=True, status_codes=["429"],
            value={"error": {"code": 429, "type": "floor_ip_cap",
                             "message": "Too many new devices from this network today. Please try again later."}},
        ),
    ],
)
class VDM00138AttestView(VDM00138JsonErrorsMixin, APIView):
    """Verify Play Integrity and mint a bearer token. No auth: it bootstraps auth."""

    authentication_classes = []
    permission_classes = []

    def post(self, request):
        if _ip_rate_limited(request, "vdm00138_attest", int(getattr(settings, "VDM00138_SESSION_MINT_IP_LIMIT", 30))):
            return backend_error(429, "rate_limit_exceeded", "Too many requests.", 429)

        try:
            declared = int(request.META.get("CONTENT_LENGTH") or 0)
        except (TypeError, ValueError):
            declared = 0
        if declared > MAX_ATTEST_BODY_BYTES or len(request.body) > MAX_ATTEST_BODY_BYTES:    # a chunked body declares no size
            return backend_error(413, "payload_too_large", "The request is too large.", 413)

        try:
            body = json.loads(request.body or b"{}")
        except (ValueError, TypeError, RecursionError):      # absurdly nested JSON is a 400, not a 500
            return backend_error(400, "invalid_request", "Body must be valid JSON.", 400)
        if not isinstance(body, dict):
            return backend_error(400, "invalid_request", "Body must be a JSON object.", 400)

        install_id = body.get("install_id")
        nonce = body.get("nonce")
        integrity_token = body.get("integrity_token")
        if not v2._valid_install_id(install_id):
            return backend_error(400, "invalid_request", "install_id is required (8-128 chars, [A-Za-z0-9_-]).", 400)
        if not isinstance(nonce, str) or not nonce.strip() or len(nonce) > 256 or not nonce.isprintable():
            return backend_error(400, "invalid_request", "nonce is required (1-256 printable characters).", 400)
        if integrity_token is not None and not isinstance(integrity_token, str):
            return backend_error(400, "invalid_request", "integrity_token must be a string.", 400)

        # Refuse a replayed attestation before spending a Google decode on it (nothing real to replay in 'off').
        if play_integrity.enforcement_mode() != "off" and not _consume_attest_nonce(install_id, nonce):
            return backend_error(409, "replayed_nonce",
                                 "This attestation nonce has already been used; generate a fresh one.", 409)

        tier, detail = play_integrity.verify_integrity(integrity_token, install_id, nonce)
        if tier == play_integrity.Tier.BLOCK:
            reason = detail.get("reason", "")

            # (a) We COULD NOT verify (Google error, outage, decode budget used up, stale token): not the device's
            # fault. A retryable status, distinct from 503 and 403, and the app must not show a device error.
            if play_integrity.is_unverifiable(reason):
                from .vdm00138_config import pi_value
                status = int(pi_value("integrity_unavailable_status", 425))
                return _json({"error": {
                    "code": status, "type": "integrity_unavailable",
                    "message": "Couldn't verify your device right now. Please try again.",
                    "reason": reason, "retryable": True,
                }}, status)

            # (b) Device-QUALITY failure: give the LIMITED floor (a small working session) instead of a dead 403,
            # bounded by the per-IP cap on distinct failing install_ids.
            if play_integrity.is_device_quality_block(reason):
                if not vdm00138_floor.floor_ip_distinct_allowed(request, install_id):
                    return backend_error(
                        429, "floor_ip_cap",
                        "Too many new devices from this network today. Please try again later.", 429,
                    )
                return _json(_limited_token(install_id, reason), 200)

            # (c) Request-AUTHENTICITY failure (tamper, proxy, wrong package, hash mismatch): a real negative
            # signal, hard 403. Google's remediation code is added only when one is actionable (never for tampering).
            err = {"code": 403, "type": "integrity_failed", "message": "Device failed integrity verification.",
                   "reason": reason, "retryable": False}
            remediation = play_integrity.remediation_for(reason)
            if remediation:
                err["remediation"] = remediation
            return _json({"error": err}, 403)

        # ALLOW mints plainly; a direct LIMITED verdict (basic / virtual integrity) carries the reason and the
        # remediation code the same as the softened floor (as in ACD00308, the per-IP cap guards the softened
        # device-quality path only; this device passed basic / virtual integrity).
        if tier == play_integrity.Tier.LIMITED:
            return _json(_limited_token(install_id, detail.get("reason", "")), 200)
        return _json(mint_access_token(install_id, tier), 200)
