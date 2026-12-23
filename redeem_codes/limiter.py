"""
Wrong-guess limiter (brute-force protection for /redeem), per project.

A redeem code is one shared static value, so the only real attack is guessing it. Every WRONG code counts against the
enrolled device AND against the caller's IP inside a rolling window; past either cap the endpoint answers 429 (even for the
correct code) until the window expires. A correct code resets the device's counter. Counters live in the shared cache (Redis
in production, LocMem locally) under a namespace that includes the project, so one app's lockout never affects another. A
cache outage fails OPEN (availability) because the device signature and the enrollment throttles still stand.
"""

import logging

from django.conf import settings
from django.core.cache import cache

logger = logging.getLogger(__name__)


def max_wrong_per_device(project) -> int:
    return int(project.setting("MAX_WRONG_ATTEMPTS", 5))


def max_wrong_per_ip(project) -> int:
    return int(project.setting("MAX_WRONG_ATTEMPTS_PER_IP", 30))


def window_seconds(project) -> int:
    return int(project.setting("ATTEMPT_WINDOW_SECONDS", 3600))


def client_ip(request) -> str:
    """Originating IP for the limiter. X-Forwarded-For is client-controllable, so only the right-most
    GENORA_TRUSTED_PROXY_COUNT hops (appended by our own proxies) are trusted; 0 = use REMOTE_ADDR."""
    trusted = int(getattr(settings, "GENORA_TRUSTED_PROXY_COUNT", 0))
    if trusted > 0:
        hops = [p.strip() for p in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",") if p.strip()]
        if len(hops) >= trusted:
            return hops[-trusted]
    return request.META.get("REMOTE_ADDR", "unknown")


def _keys(project, request):
    device = getattr(request, "redeem_device", None)
    device_id = str(getattr(device, "id", "") or "")
    ns = f"{project.slug}:redeem:wrong"
    return f"{ns}:device:{device_id}", f"{ns}:ip:{client_ip(request)}"


def locked_out(project, request) -> bool:
    """True when this device or this IP has already used up its wrong guesses in the window."""
    device_key, ip_key = _keys(project, request)
    try:
        return (
            int(cache.get(device_key) or 0) >= max_wrong_per_device(project)
            or int(cache.get(ip_key) or 0) >= max_wrong_per_ip(project)
        )
    except Exception:
        logger.exception("redeem limiter read failed; failing open")
        return False


def record_wrong_guess(project, request) -> None:
    """Count one wrong code against the device and the IP (atomic increment; the window starts at the first miss)."""
    window = window_seconds(project)
    for key in _keys(project, request):
        try:
            cache.add(key, 0, timeout=window)
            cache.incr(key)
        except Exception:
            logger.exception("redeem limiter write failed; failing open")


def clear_wrong_guesses(project, request) -> None:
    """A correct code forgives this device's earlier misses (the IP counter is left to expire)."""
    try:
        cache.delete(_keys(project, request)[0])
    except Exception:
        logger.exception("redeem limiter reset failed")
