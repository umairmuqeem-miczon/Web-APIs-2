"""Import the Audius artists whose country we know, once (VDM00138 country lists, see vdm00138/vdm00138_catalog.py).

    python manage.py import_vdm00138_artists
    python manage.py refresh_vdm00138_answers      # then fetch their songs now instead of in the weekly run

Uses the refresh share of the Audius budget. Safe to repeat: known artists are updated and new ones added.
"""
import time

from django.core.management.base import BaseCommand, CommandError

from vdm00138 import vdm00138_audius as audius
from vdm00138 import vdm00138_budget as budget
from vdm00138 import vdm00138_catalog as catalog
from vdm00138.models import VDM00138Artist

ATTEMPTS = 3        # for the per-second limit only


class Command(BaseCommand):
    help = "Import the Audius artists with a known country (Video Downloader App - Mesh)."

    def handle(self, *args, **options):
        if not audius.storage_enabled():
            raise CommandError("VDM00138_STORE_RESPONSES is off: nothing may be saved.")
        artists, skipped = {}, 0
        for query in catalog.artist_pages():
            try:
                artists.update((user["id"], {field: user.get(field) for field in catalog.ARTIST_FIELDS})
                               for user in self._page(query) if isinstance(user, dict) and user.get("id"))
            except audius.UpstreamRejected:
                continue
            except audius.UpstreamError as exc:
                if exc.budget_used:
                    catalog.save_artists(artists.values())
                    raise CommandError(f"Stopped: {exc}. What was found is kept; run it again later for the rest.")
                skipped += 1
        catalog.save_artists(artists.values())
        self.stdout.write(f"{VDM00138Artist.objects.count()} artists with a known country, {skipped} pages skipped")

    def _page(self, query):
        """One page of artists. Waits and tries again when the per-second limit is hit."""
        for attempt in range(1, ATTEMPTS + 1):
            try:
                return audius.fetch(query, kind=budget.REFRESH)
            except audius.UpstreamError as exc:
                if not exc.budget_used or exc.retry_after > 1 or attempt == ATTEMPTS:
                    raise
                time.sleep(exc.retry_after)
