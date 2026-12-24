"""
VDM00138 (Video Downloader App - Mesh) per-IP anti-rotation cap for the failing-device floor.

Same logic as floor_ip_distinct_allowed() in LFT00258 / ACD00308 / Genora 326 (their *_promo.py). This project has no
reviewer promo code, so only the floor part of that module exists here.

The cap counts DISTINCT failing-integrity ``install_id``s per IP per day (not attests), so a device re-attesting with the
same id is counted once; only brand-new ids beyond the cap are turned away (with ``429 floor_ip_cap``, never a device 403).
"""

import hashlib
import logging
import time

from django.core.cache import cache

logger = logging.getLogger(__name__)

# Cache keys live for ~25h so a daily (UTC) counter spans the whole day plus skew.
_DAY_TTL = 90000


def _h(value):
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def _incr(key):
    """Add-then-incr daily counter; returns the current count (1 on first hit)."""
    if cache.add(key, 1, timeout=_DAY_TTL):
        return 1
    return cache.incr(key)


def floor_ip_distinct_allowed(request, install_id):
    """Return True if this IP may mint a floor session for ``install_id`` today.

    An already-seen id always passes; only a NEW id beyond the cap is refused. Cap 0 disables the control. Fails OPEN on
    a cache error (availability over strictness); the global decode ceiling still bounds abuse."""
    from .v2_views import _client_ip
    from .vdm00138_config import pi_value

    cap = int(pi_value("floor_mint_daily_per_ip", 200))
    if cap <= 0:
        return True
    try:
        ip = _client_ip(request)
        day = time.strftime("%Y%m%d", time.gmtime())
        seen_key = f"vdm00138:floorip:seen:{day}:{ip}:{_h(install_id)}"
        if not cache.add(seen_key, 1, timeout=_DAY_TTL):
            return True
        return _incr(f"vdm00138:floorip:count:{day}:{ip}") <= cap
    except Exception:
        logger.exception("vdm00138 floor per-IP cap check failed")
        return True
