"""
Reusable API security utilities.

Provides HMAC-SHA256 request authentication that can be used across any
Django/DRF app. Designed so each consumer supplies its own credentials and
optional cache namespace — no hard-coded app identifiers.

Quick usage:

    from core.utils import HMACAuthMixin
    from django.conf import settings
    from rest_framework.views import APIView

    class MyView(HMACAuthMixin, APIView):
        nonce_cache_prefix = "myapp_nonce"  # optional, namespaces replay cache

        def get_hmac_credentials(self):
            return settings.MYAPP_HMAC_KEY_ID, settings.MYAPP_HMAC_SECRET

        def post(self, request):
            ...

Authorization header format expected from clients:

    HMAC-SHA256 <key_id>:<unix_timestamp>:<nonce>:<hex_signature>

Signing string (client side):

    "{key_id}:{unix_timestamp}:{nonce}"

Signature:

    HMAC-SHA256(secret, signing_string).hexdigest()
"""

import hashlib
import hmac
import json
import re
import time

from django.core.cache import cache
from django.http import HttpResponse
from rest_framework.authentication import BaseAuthentication


# Reject requests whose timestamp is more than this many seconds away from server time.
HMAC_TIMESTAMP_TOLERANCE_SECONDS = 300  # ±5 minutes

# Allowed nonce shape — alphanumerics and hyphens, 8-64 chars (covers UUIDs).
HMAC_NONCE_PATTERN = re.compile(r'^[a-zA-Z0-9\-]{8,64}$')

# Default cache prefix for the nonce replay table. Override per-app for isolation.
HMAC_NONCE_CACHE_PREFIX = "hmac_nonce"


class HMACAuthFailed(Exception):
    """Raised when an incoming request fails HMAC verification."""


class HMACSchemeMarker(BaseAuthentication):
    """
    No-op DRF authenticator used solely so drf-spectacular's schema generation
    can detect and document the HMAC-SHA256 scheme (see core.schema.
    HMACAuthenticationScheme). Always returns None -- real verification stays
    entirely in HMACAuthMixin.initial(); this class never authenticates
    anything and changes nothing about runtime request handling.
    """

    def authenticate(self, request):
        return None


def auth_error_response(code=401, message="Request authentication failed."):
    """Standard JSON unauthorized response — matches existing error envelope."""
    return HttpResponse(
        json.dumps({
            "error": {
                "code": code,
                "type": "unauthorized",
                "message": message,
            }
        }),
        status=code,
        content_type="application/json",
    )


def verify_hmac_authorization(auth_header, key_id, secret, cache_prefix=HMAC_NONCE_CACHE_PREFIX):
    """
    Validates an HMAC-SHA256 Authorization header value.

    Lower-level than verify_hmac_request — takes the raw header string directly,
    so it can be reused by non-HTTP transports (e.g. WebSocket scope headers).

    Args:
        auth_header: Raw Authorization header value, e.g.
            "HMAC-SHA256 <key_id>:<timestamp>:<nonce>:<signature>"
        key_id: Expected public key identifier for this caller.
        secret: Shared HMAC secret bound to that key_id.
        cache_prefix: Namespace for the replay-protection cache.

    Returns:
        bool: True if signature is valid and nonce is fresh, False otherwise.
    """
    if not key_id or not secret:
        return False

    if not auth_header:
        return False

    auth_header = auth_header.strip()
    if not auth_header.startswith("HMAC-SHA256 "):
        return False

    parts = auth_header[len("HMAC-SHA256 "):].split(":", 3)
    if len(parts) != 4:
        return False

    received_key_id, timestamp_str, nonce, received_sig = parts

    if received_key_id != key_id:
        return False

    try:
        timestamp = int(timestamp_str)
    except ValueError:
        return False

    if abs(int(time.time()) - timestamp) > HMAC_TIMESTAMP_TOLERANCE_SECONDS:
        return False

    if not HMAC_NONCE_PATTERN.match(nonce):
        return False

    # cache.add() is atomic: returns False if the key already exists, preventing replay.
    nonce_cache_key = f"{cache_prefix}:{key_id}:{nonce}"
    if not cache.add(nonce_cache_key, 1, timeout=HMAC_TIMESTAMP_TOLERANCE_SECONDS * 2):
        return False

    signing_string = f"{key_id}:{timestamp_str}:{nonce}"
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        signing_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    return hmac.compare_digest(expected_sig, received_sig)


def verify_hmac_request(request, key_id, secret, cache_prefix=HMAC_NONCE_CACHE_PREFIX):
    """
    Validates HMAC-SHA256 signed HTTP requests.

    Thin wrapper that extracts the Authorization header from a Django/DRF
    request and delegates to verify_hmac_authorization().

    Args:
        request: Django/DRF request object.
        key_id: Expected public key identifier for this caller.
        secret: Shared HMAC secret bound to that key_id.
        cache_prefix: Namespace for the replay-protection cache.

    Returns:
        bool: True if signature is valid and nonce is fresh, False otherwise.
    """
    auth_header = request.headers.get("Authorization", "")
    return verify_hmac_authorization(auth_header, key_id, secret, cache_prefix)


class HMACAuthMixin:
    """
    DRF APIView mixin enforcing HMAC-SHA256 authentication on every request.

    Subclasses MUST override `get_hmac_credentials()` to return a (key_id, secret)
    tuple — typically pulled from Django settings.

    Optionally override `nonce_cache_prefix` to isolate replay-protection state
    between different APIs sharing the same Django cache backend.

    On failure, returns a 401 JSON response with the standard auth-error shape.
    """

    nonce_cache_prefix = HMAC_NONCE_CACHE_PREFIX
    authentication_classes = [HMACSchemeMarker]
    permission_classes = []

    def get_hmac_credentials(self):
        """Override to return a (key_id, secret) tuple for this view/app."""
        raise NotImplementedError(
            "Subclasses of HMACAuthMixin must implement get_hmac_credentials()."
        )

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        key_id, secret = self.get_hmac_credentials()
        if not verify_hmac_request(request, key_id, secret, cache_prefix=self.nonce_cache_prefix):
            self.permission_denied(request)

    def permission_denied(self, request, message=None, code=None):
        raise HMACAuthFailed()

    def handle_exception(self, exc):
        if isinstance(exc, HMACAuthFailed):
            return auth_error_response()
        return super().handle_exception(exc)
