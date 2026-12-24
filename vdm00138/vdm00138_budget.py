"""
VDM00138: the shared Audius call budget (500,000 calls per 30 days and 10 per second on the free plan).

Audius does not reset on the 1st of the month: it adds up the calls of the last 30 days
(github.com/AudiusProject/api, api/rate_limit_middleware.go). So we keep one row per UTC day and add up the same window.
The previous days never change, which leaves one conditional UPDATE on today's row per Audius call.

    USER     live calls for app users, up to VDM00138_USER_CALL_LIMIT (450,000 = 90%, the TI00319 safety margin)
    REFRESH  the weekly refresh, while users + refresh stay under VDM00138_TOTAL_CALL_LIMIT (495,000)

A call is counted before it is made and never given back: Audius counts failed calls too. When the counter cannot be read
the answer is "no budget": the saved copy is served rather than risk running over the plan.
"""

import logging
import time
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.db import DatabaseError
from django.db.models import F, Sum
from django.db.models.functions import Coalesce
from django.utils import timezone

from .models import VDM00138DailyCalls

logger = logging.getLogger(__name__)

USER = "user_calls"
REFRESH = "refresh_calls"

WINDOW_DAYS = 30                    # Audius: date >= CURRENT_DATE - INTERVAL '30 days'
_PREVIOUS_DAYS_TTL = 300
_PAUSE_KEY = "vdm00138:audius:pause"


def _limits():
    return (int(getattr(settings, "VDM00138_USER_CALL_LIMIT", 450000)),
            int(getattr(settings, "VDM00138_TOTAL_CALL_LIMIT", 495000)))


def _previous_days(today):
    """(user calls, all calls) of the window before today. Closed days, so a short cache is safe."""
    key = f"vdm00138:audius:previous:{today}"
    totals = cache.get(key)
    if totals is None:
        sums = VDM00138DailyCalls.objects.filter(
            day__gte=today - timedelta(days=WINDOW_DAYS), day__lt=today,
        ).aggregate(user=Coalesce(Sum(USER), 0), refresh=Coalesce(Sum(REFRESH), 0))
        totals = (sums["user"], sums["user"] + sums["refresh"])
        cache.set(key, totals, timeout=_PREVIOUS_DAYS_TTL)
    return totals


def _room_today(kind):
    """Queryset of today's row while `kind` still has budget (empty when it is used up)."""
    today = timezone.now().date()
    user_limit, total_limit = _limits()
    previous_user, previous_total = _previous_days(today)
    rows = VDM00138DailyCalls.objects.filter(day=today).annotate(all_calls=F(USER) + F(REFRESH)).filter(
        all_calls__lt=total_limit - previous_total)
    if kind == USER:
        rows = rows.filter(user_calls__lt=user_limit - previous_user)
    return rows


def reserve(kind):
    """Count one Audius call of `kind`; False when the budget is used up (or cannot be read)."""
    try:
        if _room_today(kind).update(**{kind: F(kind) + 1}):
            return True
        _, created = VDM00138DailyCalls.objects.get_or_create(day=timezone.now().date())
        return bool(created and _room_today(kind).update(**{kind: F(kind) + 1}))
    except DatabaseError:
        logger.exception("vdm00138: the Audius call counter is unavailable")
        return False


def available(kind):
    """True while `kind` has budget left. Counts nothing."""
    try:
        VDM00138DailyCalls.objects.get_or_create(day=timezone.now().date())
        return not paused() and _room_today(kind).exists()
    except DatabaseError:
        logger.exception("vdm00138: the Audius call counter is unavailable")
        return False


def pause(seconds):
    """Stop all Audius calls for a while (Audius answered 429)."""
    cache.set(_PAUSE_KEY, 1, timeout=max(1, int(seconds)))


def paused():
    return bool(cache.get(_PAUSE_KEY))


def take_slot(share=1.0, wait=2.0):
    """Wait up to `wait` seconds for a free call slot under the per-second limit; False when there is none.

    Sliding window over two one-second counters, because Audius also looks at the last full second. `share` keeps a
    background job to part of the limit so it cannot starve users. A cache failure lets the call through: Audius's own
    429 is still handled."""
    limit = max(1, int(int(getattr(settings, "VDM00138_AUDIUS_PER_SECOND", 10)) * share))
    deadline = time.monotonic() + wait
    while True:
        now = time.time()
        second = int(now)
        key = f"vdm00138:audius:rps:{second}"
        try:
            previous = int(cache.get(f"vdm00138:audius:rps:{second - 1}") or 0)
            cache.add(key, 0, timeout=5)
            if cache.incr(key) + previous * (1 - (now - second)) <= limit:
                return True
            cache.decr(key)
        except Exception:
            logger.exception("vdm00138: per-second limit check failed")
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)
