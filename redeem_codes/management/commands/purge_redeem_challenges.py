"""Delete expired / used enrollment challenges (all projects).

`POST /api/<slug>/auth/challenge` is unauthenticated (a device has no key yet), so rows accumulate. They are IP-throttled,
but run this from cron to keep the table small:

    python manage.py purge_redeem_challenges
    python manage.py purge_redeem_challenges --older-than-hours 24
"""

from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db.models import Q
from django.utils import timezone

from redeem_codes.models import EnrollmentChallenge


class Command(BaseCommand):
    help = "Delete expired or consumed redeem-code enrollment challenges."

    def add_arguments(self, parser):
        parser.add_argument(
            "--older-than-hours",
            type=int,
            default=1,
            help="Only delete rows whose expiry / use is older than this (default 1).",
        )

    def handle(self, *args, **options):
        cutoff = timezone.now() - timedelta(hours=options["older_than_hours"])
        deleted, _ = EnrollmentChallenge.objects.filter(
            Q(expires_at__lt=cutoff) | Q(consumed_at__lt=cutoff)
        ).delete()
        self.stdout.write(f"Deleted {deleted} enrollment challenge(s).")
