"""
Models of the shared redeem-code engine (see projects.py).

* `Device` / `EnrollmentChallenge`: the Android Keystore device-auth tables. Every row belongs to ONE project; every lookup
  filters by project, so a device enrolled for one app is unknown to every other app.
* `RedeemConfig`: one row per project with its static redeem code and ON/OFF switch, editable in Django admin.

A `Device` is one app install, identified by the public half of a key that lives in the phone's Android Keystore. Requests
are signed with the private half, which never leaves the secure hardware.
"""

import logging
import re
import uuid

from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone

from .projects import PROJECT_CHOICES

logger = logging.getLogger(__name__)

# A redeem code is at most 5 characters long and uses only the digits 2-9 (never 0 or 1, which are easy to misread as O and I).
# Dashes, spaces and case are ignored when comparing, so the rule applies to the normalized code.
MAX_CODE_LENGTH = 5
ALLOWED_CODE_CHARS = "23456789"
CODE_RULE = "at most 5 digits, using only the digits 2 to 9 (no 0 and no 1)"

SECURITY_LEVEL_CHOICES = [
    ("software", "Software"),
    ("trusted_environment", "Trusted Environment (TEE)"),
    ("strongbox", "StrongBox"),
    ("unknown", "Unknown"),
]

DEVICE_STATUS_CHOICES = [
    ("active", "Active"),
    ("blocked", "Blocked"),
    ("revoked", "Revoked"),
]


class Device(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    project = models.CharField(max_length=16, choices=PROJECT_CHOICES, db_index=True)

    # EC P-256 public key (PEM SPKI) + SHA-256 of its DER SPKI for dedupe (unique per project).
    public_key_pem = models.TextField()
    public_key_fingerprint = models.CharField(max_length=64)

    attestation_verified = models.BooleanField(
        default=False,
        help_text="Attestation chain validated to a Google hardware root and the issued challenge matched.",
    )
    hardware_backed = models.BooleanField(default=False)
    security_level = models.CharField(max_length=32, choices=SECURITY_LEVEL_CHOICES, default="unknown")
    attestation_security_level = models.CharField(max_length=32, choices=SECURITY_LEVEL_CHOICES, default="unknown")
    verified_boot_state = models.CharField(max_length=32, blank=True, null=True)
    device_locked = models.BooleanField(null=True, blank=True)
    attestation_version = models.IntegerField(null=True, blank=True)
    keymaster_version = models.IntegerField(null=True, blank=True)
    os_version = models.IntegerField(null=True, blank=True)

    # Untrusted, client-supplied metadata (model, OS, app version).
    client_info = models.JSONField(default=dict, blank=True)

    status = models.CharField(max_length=16, choices=DEVICE_STATUS_CHOICES, default="active", db_index=True)
    block_reason = models.CharField(max_length=255, blank=True, null=True)

    enrolled_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(null=True, blank=True)
    request_count = models.BigIntegerField(default=0)

    class Meta:
        db_table = "redeem_device"
        constraints = [
            models.UniqueConstraint(fields=["project", "public_key_fingerprint"], name="redeem_device_project_key_uniq"),
        ]
        indexes = [models.Index(fields=["project", "status", "enrolled_at"], name="redeem_device_status_idx")]

    def __str__(self) -> str:
        return f"{self.project} {self.id} ({self.security_level}/{self.status})"

    @property
    def is_active(self) -> bool:
        return self.status == "active"


class EnrollmentChallenge(models.Model):
    """One-time server challenge bound into a key's attestation certificate, so an attestation chain minted for someone
    else cannot be replayed. Bound to the project it was issued for."""

    project = models.CharField(max_length=16, choices=PROJECT_CHOICES, db_index=True)
    challenge = models.CharField(max_length=128, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)
    consumed_at = models.DateTimeField(null=True, blank=True)
    client_ip = models.CharField(max_length=64, blank=True, default="")

    class Meta:
        db_table = "redeem_enrollment_challenge"

    def __str__(self) -> str:
        return f"{self.project} {self.challenge[:12]}… ({'used' if self.consumed_at else 'open'})"

    def is_usable(self) -> bool:
        return self.consumed_at is None and timezone.now() < self.expires_at


def normalize_code(value) -> str:
    """Canonical form used for comparing codes: upper-case, with whitespace and dashes removed."""
    return re.sub(r"[\s\-]+", "", str(value or "")).upper()


def code_problem(value):
    """Why `value` is not an allowed redeem code, or None. An empty code is allowed (= not configured yet)."""
    code = normalize_code(value)
    if not code:
        return None
    if len(code) > MAX_CODE_LENGTH:
        return f"The redeem code is {len(code)} characters long; it must be {CODE_RULE}."
    if any(ch not in ALLOWED_CODE_CHARS for ch in code):
        return f"The redeem code must be {CODE_RULE}."
    return None


def validate_redeem_code(value):
    problem = code_problem(value)
    if problem:
        raise ValidationError(problem)


class RedeemConfig(models.Model):
    """The whole redeem feature of a project is two values, kept in one row so they can be changed in Django admin with no
    redeploy:

        code     the one static redeem code every user of that app types in (never shipped in the app)
        enabled  True = the code can be redeemed, False = redeeming is unavailable

    Until the project's row exists, the env values <ID>_REDEEM_CODE / <ID>_REDEEM_ENABLED are used (see current_config()).
    Once it exists, the row wins. One row per project.
    """

    project = models.CharField(max_length=16, choices=PROJECT_CHOICES, unique=True)
    code = models.CharField(
        max_length=16, blank=True, default="", validators=[validate_redeem_code],
        help_text="The static redeem code: " + CODE_RULE + ". Spaces and dashes are ignored when users type it.",
    )
    enabled = models.BooleanField(
        default=False,
        help_text="ON: the code can be redeemed. OFF: redeeming answers 'unavailable' and the app hides the option.",
    )
    redeem_count = models.PositiveBigIntegerField(default=0, editable=False)
    last_redeemed_at = models.DateTimeField(null=True, blank=True, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "redeem_config"
        verbose_name = "redeem-code settings"
        verbose_name_plural = "redeem-code settings"

    def __str__(self):
        return f"{self.project}: redeem code {'ON' if self.enabled else 'OFF'} ({self.redeem_count} redeemed)"

    def save(self, *args, **kwargs):
        # Every write path (admin, shell, scripts) goes through the same rule; the code is stored in its normalized form.
        validate_redeem_code(self.code)
        self.code = normalize_code(self.code)
        super().save(*args, **kwargs)


def current_config(project):
    """(code, enabled) of a project. Its database row wins once it exists; before that the env defaults apply."""
    row = RedeemConfig.objects.filter(project=project.id).first()
    if row is not None:
        code, enabled = row.code or "", bool(row.enabled)
    else:
        code, enabled = project.setting("REDEEM_CODE", "") or "", bool(project.setting("REDEEM_ENABLED", False))
    problem = code_problem(code)
    if problem:
        # Never serve a code that breaks the rule: treat it as "not configured" (clean 500 on redeem, status false).
        logger.error("%s: ignoring the configured redeem code. %s", project.id, problem)
        return "", enabled
    return code, enabled


class ManagedRedeemProject(models.Model):
    """A redeem project managed from TaskZone, instead of the static projects.py registry.

    Lets a new app be added with no code change: TaskZone generates the code and
    pushes identity (slug/scheme/name) here via the internal endpoint. The code
    and ON/OFF switch live in ``RedeemConfig`` keyed by the SAME ``project_key``,
    and the device/challenge tables scope by it too, so the engine's
    ``current_config()`` and keystore auth work unchanged. Served at
    ``/api/promo/<slug>/`` by the dynamic views (see views/managed.py).
    """

    project_key = models.CharField(
        max_length=16, unique=True,
        help_text="TaskZone full_id; also the RedeemConfig / Device project key.",
    )
    slug = models.SlugField(max_length=120, unique=True, help_text="URL prefix: /api/promo/<slug>/")
    scheme = models.CharField(
        max_length=16, unique=True,
        help_text="Signing-scheme prefix in the canonical string (unique per project).",
    )
    name = models.CharField(max_length=255, blank=True, default="")
    active = models.BooleanField(default=True, help_text="Only active projects are served.")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "redeem_managed_project"
        verbose_name = "managed redeem project"

    def __str__(self):
        return f"{self.project_key} -> /api/promo/{self.slug}/"
