import hashlib
import hmac
import time
import uuid

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = (
        "Print a ready-to-paste HMAC-SHA256 Authorization header for testing "
        "HMAC-secured endpoints in Swagger (/api/docs/) or curl. Valid for 5 "
        "minutes from generation. Defaults to API_HMAC_KEY_ID/API_HMAC_SECRET."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--key-id-setting",
            default="API_HMAC_KEY_ID",
            help="Name of the Django setting holding the key id (default: API_HMAC_KEY_ID)",
        )
        parser.add_argument(
            "--secret-setting",
            default="API_HMAC_SECRET",
            help="Name of the Django setting holding the shared secret (default: API_HMAC_SECRET)",
        )

    def handle(self, *args, **options):
        key_id = getattr(settings, options["key_id_setting"], None)
        secret = getattr(settings, options["secret_setting"], None)

        if not key_id or not secret:
            raise CommandError(
                f"settings.{options['key_id_setting']} / settings.{options['secret_setting']} "
                "are not set."
            )

        timestamp = int(time.time())
        nonce = str(uuid.uuid4())
        signing_string = f"{key_id}:{timestamp}:{nonce}"
        signature = hmac.new(secret.encode("utf-8"), signing_string.encode("utf-8"), hashlib.sha256).hexdigest()
        header = f"HMAC-SHA256 {key_id}:{timestamp}:{nonce}:{signature}"

        self.stdout.write(self.style.SUCCESS(header))
        self.stdout.write(self.style.WARNING("Valid for ~5 minutes from now. Paste into Swagger's Authorize dialog."))
