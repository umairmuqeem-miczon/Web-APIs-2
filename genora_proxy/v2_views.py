"""Client IP and per-IP rate limiting for the public attest endpoints."""

import logging

from django.conf import settings
from django.core.cache import cache

logger = logging.getLogger(__name__)


def _client_ip(request):
    """Resolve the originating client IP for per-IP rate limiting.

    X-Forwarded-For is fully client-controllable: taking its first hop lets an
    attacker forge a fresh IP per request and sail past the limiter that gates
    the Google-decode-amplifying attest endpoints. So we trust ONLY
    the right-most GENORA_TRUSTED_PROXY_COUNT hops (the ones our own infra
    appends) and read the address just before them; anything a client injects
    sits to the left of that and is ignored.

    Default 0 = trust no proxy → use REMOTE_ADDR and ignore XFF entirely (secure
    by default). Deployments behind N reverse proxies/load balancers MUST set
    GENORA_TRUSTED_PROXY_COUNT=N, otherwise every client collapses onto the
    proxy's IP and shares one rate-limit bucket.
    """
    trusted = int(getattr(settings, "GENORA_TRUSTED_PROXY_COUNT", 0))
    if trusted > 0:
        xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
        hops = [p.strip() for p in xff.split(",") if p.strip()]
        if len(hops) >= trusted:
            # e.g. trusted=1 → hops[-1]; the client cannot control this position
            # because our proxy overwrote/appended it.
            return hops[-trusted]
    return request.META.get("REMOTE_ADDR", "unknown")


def _ip_rate_limited(request, bucket, limit, window_seconds=60):
    """Fixed-window per-IP limiter backed by the cache.

    Returns True if this request exceeds `limit` within `window_seconds`.
    Fails open (returns False) on any cache error — availability over strictness
    for the bootstrap endpoints.
    """
    if limit <= 0:
        return False
    ip = _client_ip(request)
    key = f"v2:rl:{bucket}:{ip}"
    try:
        # add() creates the counter at 1 on first hit in the window.
        if cache.add(key, 1, timeout=window_seconds):
            return False
        current = cache.incr(key)
        return current > limit
    except Exception:
        logger.exception("v2 rate-limit check failed for bucket=%s", bucket)
        return False
