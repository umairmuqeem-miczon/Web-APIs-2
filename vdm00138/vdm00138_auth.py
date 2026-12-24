"""
VDM00138 (Video Downloader App - Mesh) bearer authentication and per-install limits.

    1. The app attests once (POST /ai/138/attest, vdm00138_attest_views.py): Play Integrity is verified and a
       short-lived bearer token is minted with mint_access_token().
    2. Every music call carries `Authorization: Bearer <token>` plus the per-request signature headers
       (X-Sig-Timestamp / X-Sig-Nonce / X-Signature, HMAC-SHA256 keyed with the session_key returned at attest,
       query-bound and replay-protected). VDM00138BearerAuthMixin checks both.

The token lives in the shared Redis-backed v2 session store (vdm00138/v2_security.py), so it expires on its own and
can be revoked at once. A valid bearer is required in every enforcement mode.

Limits: a per-minute cap on every call, and a daily cap that counts only the calls that reach Audius (InstallMeter): an
answer from our own copy is free. The daily number comes from the attested tier only, never from a client header.
"""

import logging

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import SuspiciousOperation
from django.http import Http404
from rest_framework.exceptions import APIException, MethodNotAllowed
from rest_framework.views import APIView

from . import v2_security as v2
from .v2_quota import release_v2_usage, reserve_v2_usage, seconds_until_reset
from .views import backend_error

logger = logging.getLogger(__name__)

QUOTA_NAMESPACE = "vdm138:audius"
MINUTE_SECONDS = 60


class VDM00138AuthError(Exception):
    """A request failed bearer auth (401 re-attest, 403 revoked)."""

    def __init__(self, message="Request authentication failed.", status=401):
        super().__init__(message)
        self.message = message
        self.status = status


class VDM00138RateLimited(Exception):
    """This install is over its per-minute or daily cap; `retry_after` is in seconds."""

    def __init__(self, message, retry_after):
        super().__init__(message)
        self.retry_after = retry_after


def _require_signature():
    return bool(getattr(settings, "VDM00138_REQUIRE_REQUEST_SIGNATURE", True))


def mint_access_token(install_id, tier):
    """Bearer token bound to (install_id, tier), plus the per-request signing key (returned to the app once)."""
    ttl = int(getattr(settings, "VDM00138_ACCESS_TOKEN_TTL_SECONDS", 600))
    session = v2.create_session(install_id, integrity_tier=tier, ttl=ttl)
    return {
        "access_token": session["session_token"],
        "session_key": session["session_key"],
        "expires_in": session["expires_in"],
        "tier": tier,
    }


# ─── Limits ─────────────────────────────────────────────────────────────────

def _daily_limit(request):
    """Daily cap for this request's attested tier: VDM00138_DAILY_LIMIT for a passing device, the small floor number
    (admin row -> cfg() store -> settings) for a failing one."""
    if getattr(request, "v2_integrity_tier", "allow") == "limited":
        from .vdm00138_config import pi_value
        return int(pi_value("limited_daily_request_limit", 50))
    return int(getattr(settings, "VDM00138_DAILY_LIMIT", 150))


class InstallMeter:
    """The daily allowance of one install, spent only when a request really goes to Audius."""

    def __init__(self, request):
        self._request = request
        self._limit = _daily_limit(request)

    def reserve(self):
        if reserve_v2_usage(self._request, "text", namespace=QUOTA_NAMESPACE, limit=self._limit) is not None:
            raise VDM00138RateLimited("Daily limit reached. Please try again tomorrow.", seconds_until_reset())

    def release(self):
        release_v2_usage(self._request, "text", namespace=QUOTA_NAMESPACE, limit=self._limit)


def check_minute_limit(request):
    """Count one call of this install in the current 60 s window. A cache failure (or the add/incr expiry race) never
    turns into an error: it counts as under the limit."""
    limit = int(getattr(settings, "VDM00138_PER_MINUTE_LIMIT", 60))
    if limit <= 0:
        return
    key = f"vdm138:rl:{request.v2_install_id}"
    try:
        over = not cache.add(key, 1, timeout=MINUTE_SECONDS) and cache.incr(key) > limit
    except Exception:
        logger.exception("vdm00138: per-minute limit check failed")
        return
    if over:
        raise VDM00138RateLimited("Too many requests. Please slow down.", MINUTE_SECONDS)


# ─── Bearer auth mixin ──────────────────────────────────────────────────────

def _extract_bearer(request):
    auth = request.headers.get("Authorization", "")
    return auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else ""


def _drain_request_body(request):
    """Read the body before rejecting, so the client sees our 401/403 and not a connection reset. Never raises."""
    try:
        _ = request.body
    except Exception:
        logger.debug("vdm00138 auth: could not drain request body before reject", exc_info=True)


class VDM00138JsonErrorsMixin:
    """APIView mixin: every error the app can cause or meet answers in our JSON error shape."""

    def handle_exception(self, exc):
        if isinstance(exc, SuspiciousOperation):        # more parameters or bytes than Django accepts
            return backend_error(400, "invalid_request", "The request is malformed.", 400)
        if isinstance(exc, MethodNotAllowed):
            response = backend_error(405, "method_not_allowed", "Method not allowed.", 405)
            response["Allow"] = ", ".join(self.allowed_methods)
            return response
        if isinstance(exc, Http404):                    # DRF: ?format= names a format that does not exist
            return backend_error(400, "invalid_request", "The request is malformed.", 400)
        if isinstance(exc, APIException):
            return backend_error(exc.status_code, "invalid_request", "The request is malformed.", exc.status_code)
        logger.error("vdm00138: unexpected error in %s", type(self).__name__, exc_info=exc)
        return backend_error(500, "server_error", "Server error.", 500)


class VDM00138BearerAuthMixin:
    """APIView mixin: bearer token + per-request signature on every request. On success sets
    request.v2_install_id and request.v2_integrity_tier ("allow" | "limited")."""

    authentication_classes = []
    permission_classes = []

    def initial(self, request, *args, **kwargs):
        APIView.initial(self, request, *args, **kwargs)

        token = _extract_bearer(request)
        session = v2.get_session(token) if token else None
        if session is None:
            _drain_request_body(request)
            raise VDM00138AuthError("Valid attestation token required", status=401)

        install_id = session.get("install_id")
        if v2.is_revoked(token, install_id):
            _drain_request_body(request)
            raise VDM00138AuthError("Access revoked.", status=403)

        # GET routes: the parameters live in the query string, so the signature binds it too (as TI00319).
        if _require_signature() or request.headers.get("X-Signature"):
            if not v2.verify_request_signature(request, session.get("session_key"), bind_query=True):
                _drain_request_body(request)
                raise VDM00138AuthError("Invalid or missing request signature.", status=401)

        request.v2_install_id = install_id
        request.v2_integrity_tier = session.get("integrity_tier", "allow")
