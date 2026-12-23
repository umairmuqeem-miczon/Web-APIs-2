"""Refresh the saved Audius answers of VDM00138 now, without waiting for the weekly Celery run.

    python manage.py refresh_vdm00138_answers

Same batches, limits and progress as the weekly run (genora_proxy/vdm00138_refresh.py). Useful once after the first deploy,
and to continue a run that stopped. Safe to repeat: only answers not checked this week are asked from Audius.
"""
from django.core.management.base import BaseCommand

from genora_proxy import vdm00138_refresh


class Command(BaseCommand):
    help = "Refresh the saved Audius answers of VDM00138 (Video Downloader App - Mesh)."

    def handle(self, *args, **options):
        outcome, done = vdm00138_refresh.run_batch()
        while outcome == vdm00138_refresh.MORE:
            outcome, done = vdm00138_refresh.run_batch(done)
        self.stdout.write(f"{outcome} after {done} Audius calls")
