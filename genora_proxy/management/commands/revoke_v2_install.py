"""
Instant kill switch for a v2 install.

Usage:
    python manage.py revoke_v2_install <install_id> [--days 30]

Blocklists the install_id so every v2 request bound to it (any current or
future session) is rejected with 403 until the block expires. Use this to cut
off an abusive device without a redeploy.

To revoke a single leaked session token instead of a whole install, use the
--token flag.
"""

from django.core.management.base import BaseCommand, CommandError

from genora_proxy import v2_security as v2


class Command(BaseCommand):
    help = "Revoke a v2 install_id (or session token) — instant kill switch."

    def add_arguments(self, parser):
        parser.add_argument(
            "identifier",
            help="The install_id to revoke (or the session token if --token is set).",
        )
        parser.add_argument(
            "--token",
            action="store_true",
            help="Treat the identifier as a session token instead of an install_id.",
        )
        parser.add_argument(
            "--days",
            type=int,
            default=30,
            help="How long the install block lasts, in days (default 30). Ignored with --token.",
        )

    def handle(self, *args, **options):
        identifier = options["identifier"].strip()
        if not identifier:
            raise CommandError("An install_id (or token) is required.")

        if options["token"]:
            v2.revoke_token(identifier)
            self.stdout.write(self.style.SUCCESS(
                f"Session token revoked: {identifier[:12]}…"
            ))
            return

        days = max(1, options["days"])
        v2.revoke_install(identifier, timeout_seconds=days * 24 * 3600)
        self.stdout.write(self.style.SUCCESS(
            f"Install revoked for {days} day(s): {identifier}"
        ))
