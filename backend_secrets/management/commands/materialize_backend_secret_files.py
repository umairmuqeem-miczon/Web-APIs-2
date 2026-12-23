"""
Re-write every stored file secret to SECRETS_DIR. Run on deploy/boot so a fresh
container recovers its file secrets from the encrypted store without TaskZone
having to re-push (the backend holds its own encrypted copy).
"""
from django.core.management.base import BaseCommand

from backend_secrets import store


class Command(BaseCommand):
    help = "Materialise stored file secrets to SECRETS_DIR (deploy/boot recovery)."

    def add_arguments(self, parser):
        parser.add_argument("--project-key", default=None)
        parser.add_argument("--environment", default=None)

    def handle(self, *args, **opts):
        n = store.materialize_all_files(opts.get("project_key"), opts.get("environment"))
        self.stdout.write(self.style.SUCCESS(f"Materialised {n} file secret(s)."))
