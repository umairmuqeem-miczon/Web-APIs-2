"""Celery tasks of the proxy projects. The schedule is CELERY_BEAT_SCHEDULE in core/settings.py."""

import logging

from celery import shared_task

from . import vdm00138_refresh

logger = logging.getLogger(__name__)

# Bounded, as TaskZone's crashlytics sweep: an Audius outage or a stuck lock cannot loop forever.
VDM00138_RETRY_DELAY = 600
VDM00138_MAX_RETRIES = 4
# A batch of 10 calls needs at most about 4 minutes. A stuck item is interrupted and counted as failed, and the run goes on;
# the worker process is stopped only if that does not help, at the moment the lock of the batch expires.
VDM00138_HARD_LIMIT = vdm00138_refresh.LOCK_SECONDS
VDM00138_SOFT_LIMIT = VDM00138_HARD_LIMIT - 60


@shared_task(ignore_result=True, soft_time_limit=VDM00138_SOFT_LIMIT, time_limit=VDM00138_HARD_LIMIT)
def refresh_vdm00138_answers(done=0, attempt=0):
    """Refresh one small batch of the saved Audius answers, then queue the next one.

    The run holds one worker slot, never fans out, and checks the Audius limit before every batch."""
    outcome, done = vdm00138_refresh.run_batch(done)
    if outcome == vdm00138_refresh.MORE:
        refresh_vdm00138_answers.apply_async(kwargs={"done": done})
    elif outcome in (vdm00138_refresh.UNAVAILABLE, vdm00138_refresh.BUSY) and attempt < VDM00138_MAX_RETRIES:
        refresh_vdm00138_answers.apply_async(kwargs={"done": done, "attempt": attempt + 1}, countdown=VDM00138_RETRY_DELAY)
    else:
        logger.info("vdm00138 refresh finished: %s after %s calls", outcome, done)
