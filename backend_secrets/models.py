"""
The backend's own encrypted secret store. TaskZone pushes secrets here over a
signed channel; this app stores them envelope-encrypted (``crypto.py``) under the
backend's OWN KEK and serves Tier 1 values to the app at runtime via ``store.py``.

Nothing here ever stores a plaintext value or logs one.
"""
from __future__ import annotations

from django.db import models

from backend_secrets import crypto


class BackendSecret(models.Model):
    """One secret (env var or file) for a project+environment, envelope-encrypted.

    ``is_live`` mirrors TaskZone's tier: True = read at runtime via the
    secrets-client (no redeploy); False = bootstrap/env-only, also written to the
    managed env fragment for a blue/green re-roll.
    """

    project_key = models.CharField(max_length=32, db_index=True)
    environment = models.CharField(max_length=20, default="production")
    key = models.CharField(max_length=255)
    is_live = models.BooleanField(default=True)
    is_file = models.BooleanField(default=False)
    filename = models.CharField(max_length=255, blank=True, default="")

    # Envelope: value ciphertext + the DEK wrapped by the KEK. Never plaintext.
    ciphertext = models.TextField(blank=True, default="")
    wrapped_dek = models.TextField(blank=True, default="")

    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project_key", "environment", "key"],
                name="uniq_backend_secret_key_per_env",
            ),
        ]
        indexes = [
            models.Index(fields=["project_key", "environment"], name="backendsecret_proj_env_idx"),
        ]

    def __str__(self):
        return f"{self.key} ({self.environment}) for {self.project_key}"

    # ── value helpers (text) ──
    def set_value(self, value: str):
        self.ciphertext, self.wrapped_dek = crypto.encrypt_value(value or "")
        self.is_file = False

    def get_value(self) -> str:
        return crypto.decrypt_value(self.ciphertext, self.wrapped_dek)

    # ── value helpers (file bytes) ──
    def set_file(self, data: bytes, filename: str):
        self.ciphertext, self.wrapped_dek = crypto.encrypt_bytes(data or b"")
        self.filename = filename or ""
        self.is_file = True

    def get_file(self) -> bytes:
        return crypto.decrypt_bytes(self.ciphertext, self.wrapped_dek)

    def filename_path(self) -> str:
        """On-disk relative path a file secret is materialised to."""
        import os
        return f"secrets/{os.path.basename(self.filename)}" if self.filename else ""


class BackendSecretApplyState(models.Model):
    """Per-(project, environment) idempotency ack for the push.

    Lets the upsert endpoint short-circuit a repeated push (same content hash) and
    records the last version/time applied — the backend's own coalescing ack.
    """

    project_key = models.CharField(max_length=32)
    environment = models.CharField(max_length=20, default="production")
    last_content_hash = models.CharField(max_length=64, blank=True, default="")
    last_version = models.BigIntegerField(default=0)
    last_applied_at = models.DateTimeField(null=True, blank=True)
    last_reroll = models.CharField(max_length=20, blank=True, default="")

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project_key", "environment"],
                name="uniq_backend_secret_apply_state",
            ),
        ]

    def __str__(self):
        return f"ApplyState({self.environment}) {self.project_key}: v{self.last_version}"
