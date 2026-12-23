"""Per-request keystore signature check for the redeem-code endpoints of one project.

Expected request headers:
    X-Device-Id   enrolled device UUID (of THIS project)
    X-Timestamp   unix time (seconds); must be within the skew window
    X-Nonce       unique random value per request (replay protection)
    X-Signature   Base64 DER ECDSA/SHA-256 signature over the canonical string
                  (see canonical.py), built with the project's own signing scheme

This is a view mixin (see ../auth.py), not a DRF authentication class, on purpose. It proves the *app install* is genuine
(there are no user accounts in these apps).

Everything is scoped by project: the device lookup, the signing scheme and the replay-protection cache namespace. A device
enrolled for one project is unknown to every other project.

Replay protection uses the shared cache (`cache.add`, atomic in Redis) like the other keystore apps, so there is no database
write per request.
"""
import base64
import json
import logging
import time
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db.models import F
from django.http import HttpResponse
from django.utils import timezone

from redeem_codes.models import Device

from .canonical import build_signing_message
from .conf import get_conf

logger = logging.getLogger(__name__)

MIN_NONCE_LEN = 8
MAX_NONCE_LEN = 128


class DeviceAuthFailed(Exception):
    """Request failed keystore device authentication (always answered 401)."""

    def __init__(self, message: str = "Request authentication failed."):
        super().__init__(message)
        self.message = message


def device_auth_error_response(exc: DeviceAuthFailed) -> HttpResponse:
    response = HttpResponse(
        json.dumps({"error": {"code": 401, "type": "unauthorized", "message": exc.message}}),
        status=401,
        content_type="application/json",
    )
    response["WWW-Authenticate"] = "Signature"
    return response


def authenticate_device(request, project) -> Device:
    """Verify the signed-request headers for `project`. Returns the Device or raises `DeviceAuthFailed`."""
    meta = request.META
    device_id = meta.get("HTTP_X_DEVICE_ID")
    timestamp = meta.get("HTTP_X_TIMESTAMP")
    nonce = meta.get("HTTP_X_NONCE")
    signature_b64 = meta.get("HTTP_X_SIGNATURE")

    if not all([device_id, timestamp, nonce, signature_b64]):
        raise DeviceAuthFailed("Missing device auth headers.")

    cfg = get_conf(project)

    # Freshness first: cheap, and rejects stale requests before any DB work.
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        raise DeviceAuthFailed("Invalid X-Timestamp.")
    if abs(time.time() - ts) > cfg["REQUEST_TIMESTAMP_SKEW_SECONDS"]:
        raise DeviceAuthFailed("Request timestamp outside the allowed window.")
    if not (MIN_NONCE_LEN <= len(nonce) <= MAX_NONCE_LEN):
        raise DeviceAuthFailed("Invalid X-Nonce.")

    try:
        device = Device.objects.get(pk=device_id, project=project.id)
    except (Device.DoesNotExist, ValidationError, ValueError, TypeError):
        # A non-UUID X-Device-Id raises ValidationError, not DoesNotExist. A device of another project is "unknown" too.
        raise DeviceAuthFailed("Unknown device.")
    if device.status != "active":
        raise DeviceAuthFailed(f"Device is {device.status}.")

    if cfg["ENFORCE_ATTESTATION"]:
        if not device.attestation_verified:
            raise DeviceAuthFailed("Device attestation not verified.")
        if cfg["REQUIRE_HARDWARE_SECURITY"] and not device.hardware_backed:
            raise DeviceAuthFailed("Device key is not hardware-backed.")

    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception:
        raise DeviceAuthFailed("Malformed X-Signature.")

    django_request = getattr(request, "_request", request)
    message = build_signing_message(
        scheme=project.scheme,
        method=django_request.method,
        path=django_request.path,
        query_string=meta.get("QUERY_STRING", ""),
        device_id=device_id,
        timestamp=timestamp,
        nonce=nonce,
        body=django_request.body,
    )

    try:
        public_key = serialization.load_pem_public_key(device.public_key_pem.encode())
    except Exception:
        raise DeviceAuthFailed("Device key could not be loaded.")
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise DeviceAuthFailed("Device key is not an EC key.")

    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise DeviceAuthFailed("Signature verification failed.")

    # Replay protection. Consume the nonce only after the signature is valid, so unauthenticated callers cannot burn a real
    # device's nonces. The namespace includes the project.
    ttl = cfg["NONCE_TTL_SECONDS"]
    if not cache.add(f"{project.slug}_dev_nonce:{device.pk}:{nonce}", 1, timeout=ttl):
        raise DeviceAuthFailed("Replay detected (nonce already used).")

    _touch_device(device, cfg)
    return device


def _touch_device(device: Device, cfg) -> None:
    """Update last_seen/request_count at most once per interval, without firing model signals."""
    now = timezone.now()
    gap = timedelta(seconds=cfg["LAST_SEEN_THROTTLE_SECONDS"])
    if device.last_seen_at is None or (now - device.last_seen_at) >= gap:
        Device.objects.filter(pk=device.pk).update(last_seen_at=now, request_count=F("request_count") + 1)
