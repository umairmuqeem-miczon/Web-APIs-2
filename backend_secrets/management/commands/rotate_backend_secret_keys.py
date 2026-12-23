"""
Rotate the KEK: re-wrap every secret's DEK onto the newest ``SECRET_STORE_KEYS``
entry. The value ciphertext is NOT rewritten (envelope encryption) — only the
small wrapped-DEK token changes, so rotation is cheap and safe.

Usage: prepend a new key to SECRET_STORE_KEYS (newest first), deploy, run this,
then drop the old key.
"""
from django.core.management.base import BaseCommand
from django.db import transaction

from backend_secrets import crypto
from backend_secrets.models import BackendSecret


class Command(BaseCommand):
    help = "Re-wrap all backend secret DEKs onto the newest KEK."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, **opts):
        crypto.reset_key_cache()
        dry = opts.get("dry_run")
        rewrapped = 0
        qs = BackendSecret.objects.exclude(wrapped_dek="")
        for row in qs.iterator():
            new_wrapped = crypto.rewrap_dek(row.wrapped_dek)
            if new_wrapped != row.wrapped_dek:
                if not dry:
                    with transaction.atomic():
                        BackendSecret.objects.filter(pk=row.pk).update(wrapped_dek=new_wrapped)
                rewrapped += 1
        verb = "Would re-wrap" if dry else "Re-wrapped"
        self.stdout.write(self.style.SUCCESS(f"{verb} {rewrapped} DEK(s)."))
