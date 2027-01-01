"""
VDM00138: the weekly refresh of the saved Audius answers and of the songs of the country artists, in small batches.

A run belongs to the week that starts on Sunday 03:00 UTC (REFRESH_WEEKDAY / REFRESH_HOUR, also used by the Celery
schedule). Every answer not checked since then is due, so progress lives in the table: a run that stops half way
continues where it was, running it twice does nothing extra, and an answer a user already refreshed is not bought again.
The fixed list goes first, then the artists of vdm00138_catalog.py (the longest unchecked first, up to their share of the
calls), then the answers users asked for most. A finished run drops the answers that are older than audius.KEEP_DAYS.

Each batch stops before calling Audius when the budget is used up (vdm00138_budget.py). One bad item keeps its old copy
and does not stop the others; when a whole batch fails, Audius is down: nothing is marked and the batch is tried later.
"""

import logging
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.db.models import F, Q
from django.utils import timezone

from . import vdm00138_audius as audius
from . import vdm00138_budget as budget
from . import vdm00138_catalog as catalog
from .models import VDM00138Artist, VDM00138SavedAnswer

logger = logging.getLogger(__name__)

REFRESH_WEEKDAY = 6                 # datetime.weekday(): Sunday
REFRESH_HOUR = 3
LOCK_KEY = "vdm00138:refresh:lock"
LOCK_SECONDS = 600                  # longer than one batch of 10 slow calls

# Outcome of one batch.
MORE = "more"                       # run the next batch
DONE = "done"                       # nothing left to refresh
CAPPED = "capped"                   # VDM00138_REFRESH_MAX_CALLS reached
LIMIT_REACHED = "limit_reached"     # Audius budget used up: stop without calling
UNAVAILABLE = "unavailable"         # Audius is failing: try again later
BUSY = "busy"                       # another batch is running
OFF = "off"                         # storage is switched off


def week_start(now=None):
    """The latest Sunday 03:00 UTC that is not in the future."""
    now = now or timezone.now()
    start = now.replace(hour=REFRESH_HOUR, minute=0, second=0, microsecond=0) - timedelta(
        days=(now.weekday() - REFRESH_WEEKDAY) % 7)
    return start if start <= now else start - timedelta(days=7)


def _add_fixed_list():
    long_ago = week_start() - timedelta(days=7)
    queries = [audius.Query(name, params=params) for name, params in audius.FIXED_LIST]
    VDM00138SavedAnswer.objects.bulk_create([
        VDM00138SavedAnswer(cache_key=q.key, resource=q.name, params=[list(p) for p in q.params], pinned=True,
                            checked_at=long_ago)
        for q in queries
    ], ignore_conflicts=True)
    VDM00138SavedAnswer.objects.filter(cache_key__in=[q.key for q in queries], pinned=False).update(pinned=True)


def _due_answers(size, pinned):
    return list(VDM00138SavedAnswer.objects.filter(checked_at__lt=week_start(), pinned=pinned).exclude(resource=audius.LYRICS)
                .order_by("-hits", "id").defer("payload")[:size])


def _due_artists(size):
    return list(VDM00138Artist.objects.filter(Q(checked_at__isnull=True) | Q(checked_at__lt=week_start()))
                .order_by(F("checked_at").asc(nulls_first=True), "id")[:size])


def _due(size, done):
    """The next rows to refresh after `done` calls. One batch may hold answers and artists, so that one bad item does not look
    like an outage."""
    rows = _due_answers(size, pinned=True)
    artists_left = len(audius.FIXED_LIST) + catalog.artist_room() - done - len(rows)
    if len(rows) < size and artists_left > 0:
        rows += _due_artists(min(size - len(rows), artists_left))
    if len(rows) < size:
        rows += _due_answers(size - len(rows), pinned=False)
    return rows


def _mark_checked(rows):
    for model in (VDM00138SavedAnswer, VDM00138Artist):
        kept = [row.pk for row in rows if isinstance(row, model) and row.pk]
        if kept:
            model.objects.filter(pk__in=kept).update(checked_at=timezone.now())


def _drop_old_answers():
    """Saved answers that no user asked for and no run reached for KEEP_DAYS, in short deletes."""
    before = timezone.now() - timedelta(days=audius.KEEP_DAYS)
    dropped = 0
    while deleted := audius.drop_oldest(before):
        dropped += deleted
    logger.info("vdm00138 refresh: dropped %s old answers", dropped)


def _refresh_answer(row):
    query = audius.Query(row.resource, row.target, tuple(tuple(pair) for pair in row.params))
    audius.save(query, audius.fetch(query, kind=budget.REFRESH), asked=0)


def _refresh_one(row):
    """True when Audius answered (new copy, or a refusal: a fixed-list row then keeps its old copy, any other row is
    deleted), False when Audius failed."""
    is_artist = isinstance(row, VDM00138Artist)
    kind = "artist" if is_artist else row.resource
    try:
        catalog.refresh_songs(row) if is_artist else _refresh_answer(row)
    except audius.UpstreamRejected as exc:
        logger.info("vdm00138 refresh: Audius refused a saved %s (%s)", kind, exc.kind)
        if is_artist or not row.pinned:
            row.delete()
    except audius.UpstreamError as exc:
        if exc.budget_used:
            raise
        logger.warning("vdm00138 refresh: %s not refreshed (%s)", kind, exc)
        return False
    return True


def _run_locked(done):
    if done == 0:
        _add_fixed_list()
    room = int(getattr(settings, "VDM00138_REFRESH_MAX_CALLS", 9000)) - done
    rows = _due(min(room, int(getattr(settings, "VDM00138_REFRESH_BATCH", 10))), done) if room > 0 else []
    if not rows:
        _drop_old_answers()
        return (DONE if room > 0 else CAPPED), done
    failed = []
    for row in rows:
        try:
            settled = _refresh_one(row)
        except audius.UpstreamError as exc:
            logger.info("vdm00138 refresh stopped: %s", exc)
            return (UNAVAILABLE if budget.available(budget.REFRESH) or budget.paused() else LIMIT_REACHED), done
        except Exception:       # one bad item must not end the whole weekly run
            logger.exception("vdm00138 refresh: unexpected error on a saved %s", type(row).__name__)
            settled = False
        done += 1
        if not settled:
            failed.append(row)
    if len(failed) == len(rows):
        return UNAVAILABLE, done
    # Every row of the batch, not only the failed ones: an answer that could not be saved must not stay due for ever.
    _mark_checked(rows)
    return MORE, done


def run_batch(done=0):
    """Refresh the next few answers. `done` = calls this run already made. Returns (outcome, done)."""
    if not audius.storage_enabled():
        return OFF, done
    if not budget.available(budget.REFRESH):
        return (UNAVAILABLE if budget.paused() else LIMIT_REACHED), done
    if not cache.add(LOCK_KEY, 1, timeout=LOCK_SECONDS):
        return BUSY, done
    try:
        return _run_locked(done)
    finally:
        cache.delete(LOCK_KEY)
