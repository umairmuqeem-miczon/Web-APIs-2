"""
Server-authoritative daily quota, shared by every project.

Identity is `request.v2_install_id`, set by the project's auth mixin from its attested session. The daily limit always
comes from the server (settings or the project's admin row), never from the request. Counters live in the `device_usage`
table (DeviceUsage model) under a namespaced, hashed key.
"""

import hashlib
import json
import logging
from datetime import timedelta

from django.db import transaction
from django.http import HttpResponse
from django.utils import timezone

from .models import DeviceUsage

logger = logging.getLogger(__name__)


def _bucket_key(install_id, namespace="v2"):
    """Namespaced, fixed-length key stored in DeviceUsage.device_id.

    The install_id is accepted at up to 128 chars (v2_security._INSTALL_ID_PATTERN),
    so a raw ``v2:{install_id}`` key could reach 131 chars and OVERFLOW the
    device_id column (max_length=128). Because the quota helpers fail open on a
    DB error, that overflow would silently grant unlimited quota to any client
    that simply chose a long install_id — a metering bypass. Hashing the
    install_id makes the key a constant 67 chars (``v2:`` + 64 hex) regardless of
    input length, so it always fits and can never be steered into the fail-open
    path. SHA-256 is collision-resistant, so distinct installs keep distinct
    buckets."""
    digest = hashlib.sha256(install_id.encode("utf-8")).hexdigest()
    return f"{namespace}:{digest}"


def _next_utc_midnight(now=None):
    """The exact moment a UTC-daily quota window lifts (next 00:00 UTC)."""
    now = now or timezone.now()
    return now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)


def seconds_until_reset():
    """Whole seconds until the daily quota resets, for a Retry-After header (at least 1)."""
    now = timezone.now()
    return max(1, int((_next_utc_midnight(now) - now).total_seconds()))


def _rate_limit_response(message="Daily limit reached", *, with_reset=False):
    """Standard daily-quota 429. ``error`` / ``message`` are unchanged and stable.

    ``with_reset`` (opt-in) adds the
    purely-ADDITIVE ``reset_at`` field (ISO-8601 UTC, next 00:00) and a standard
    ``Retry-After`` header, so the app can show "resets at …". It is off by default. The
    field is informational only — it grants nothing and older clients ignore it."""
    body = {"error": "rate_limit_exceeded", "message": message}
    headers = {}
    if with_reset:
        reset = _next_utc_midnight()
        body["reset_at"] = reset.isoformat().replace("+00:00", "Z")
        headers["Retry-After"] = str(seconds_until_reset())
    resp = HttpResponse(json.dumps(body), status=429, content_type="application/json")
    for key, value in headers.items():
        resp[key] = value
    return resp


# ─── Atomic reserve / release ──────────────────────────────────────────────
# "reserve" checks and increments under one row lock BEFORE the upstream call; "release" refunds it if that call does
# not succeed, so concurrent requests can never overrun the cap.

def reserve_v2_usage(request, kind, *, limit, namespace="v2", with_reset=False):
    """Atomically reserve one unit of `kind` quota for this install.

    `limit` is the server-decided daily cap of this project and tier; `namespace` keeps its counters
    separate from every other project and route kind.

    Returns None if the unit was reserved (request may proceed), or a 429
    HttpResponse if the daily cap is already reached. The counter is incremented
    inside the same row lock as the check, so concurrent requests can never both
    slip past the limit. Refund with release_v2_usage() if the upstream call
    then fails.

    Identity comes from request.v2_install_id (set by the auth mixin); limits
    come from the caller. Fails open on a genuine DB error — accounting must never
    take the API down — but the hashed bucket key (see _bucket_key) means a
    client can no longer *induce* that error to bypass metering.
    """
    if kind not in ("text", "image"):
        return None

    install_id = getattr(request, "v2_install_id", None)
    if not install_id:
        # Should never happen — the auth mixin sets it. Fail closed on identity.
        return _rate_limit_response("Invalid session.")

    if limit < 0:
        return None  # explicit unlimited (only reachable via settings)

    today = timezone.now().date()

    try:
        with transaction.atomic():
            usage, _created = DeviceUsage.objects.select_for_update().get_or_create(
                device_id=_bucket_key(install_id, namespace),
                defaults={"text_count": 0, "image_count": 0, "reset_date": today},
            )

            # Roll the daily window over inside the lock so the check and the
            # increment both see the reset.
            if usage.reset_date != today:
                usage.text_count = 0
                usage.image_count = 0
                usage.reset_date = today

            current = usage.text_count if kind == "text" else usage.image_count
            if current >= limit:
                # Persist any rollover reset so a stale reset_date doesn't linger.
                usage.save(update_fields=["text_count", "image_count", "reset_date", "updated_at"])
                return _rate_limit_response("Daily limit reached", with_reset=with_reset)

            if kind == "text":
                usage.text_count += 1
            else:
                usage.image_count += 1
            usage.save(update_fields=["text_count", "image_count", "reset_date", "updated_at"])
        return None
    except Exception:
        logger.exception("v2 quota reserve failed for %s (kind=%s)", install_id, kind)
        return None  # fail open on DB error (availability)


def release_v2_usage(request, kind, *, namespace="v2", limit=None):
    """Refund a unit reserved by reserve_v2_usage() when the upstream call did
    not succeed (non-2xx or exception), so a failed request doesn't consume the
    user's daily quota. Never raises.

    Guards against refunding into a new day (the counter has already reset) and
    against dropping below zero, so a spurious release can't manufacture quota.
    """
    if kind not in ("text", "image"):
        return

    install_id = getattr(request, "v2_install_id", None)
    if not install_id:
        return

    if limit is not None and limit < 0:
        return  # nothing was reserved for an unlimited install

    today = timezone.now().date()

    try:
        with transaction.atomic():
            usage = (
                DeviceUsage.objects.select_for_update()
                .filter(device_id=_bucket_key(install_id, namespace))
                .first()
            )
            # No row, or the day already rolled over → nothing to refund.
            if usage is None or usage.reset_date != today:
                return
            if kind == "text" and usage.text_count > 0:
                usage.text_count -= 1
            elif kind == "image" and usage.image_count > 0:
                usage.image_count -= 1
            else:
                return
            usage.save(update_fields=["text_count", "image_count", "updated_at"])
    except Exception:
        logger.exception("v2 quota release failed for %s (kind=%s)", install_id, kind)
