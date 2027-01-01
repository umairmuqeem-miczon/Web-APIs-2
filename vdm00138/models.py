"""Models shared by every project in vdm00138."""

from django.core.cache import cache
from django.db import models


class DeviceUsage(models.Model):
    """
    Per-install daily counter for metered AI requests (see v2_quota.py).

    The reset_date is in UTC. When a request arrives and the stored reset_date
    is not equal to today (UTC), both counters are reset to 0 and the date is
    advanced.
    """

    device_id = models.CharField(max_length=128, unique=True, db_index=True)
    text_count = models.IntegerField(default=0)
    image_count = models.IntegerField(default=0)
    reset_date = models.DateField()

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "device_usage"
        verbose_name = "Device usage"
        verbose_name_plural = "Device usage"

    def __str__(self):
        return f"{self.device_id} text={self.text_count} image={self.image_count} ({self.reset_date})"


class AppAttestKey(models.Model):
    """
    An Apple App Attest key that passed attestation (iOS projects).

    Stored durably (not in cache): the assertion `counter` must never go
    backwards, and losing these rows would force every device to re-attest,
    which Apple throttles.
    """

    app = models.CharField(max_length=32, db_index=True)
    key_id = models.CharField(max_length=64, unique=True)
    install_id = models.CharField(max_length=128, db_index=True)
    public_key = models.BinaryField()  # DER SubjectPublicKeyInfo of the attested key
    counter = models.BigIntegerField(default=0)
    environment = models.CharField(max_length=16, default="production")  # production | sandbox
    receipt = models.BinaryField(blank=True, default=b"")
    revoked = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "app_attest_key"

    def __str__(self):
        return f"{self.app}:{self.key_id[:12]} counter={self.counter} ({self.environment})"


class VDM00138PlayIntegrityConfig(models.Model):
    """Runtime-tunable VDM00138 (Video Downloader App - Mesh) Play-Integrity knobs (admin-editable), read by
    vdm00138.vdm00138_config.get_vdm00138_pi_config() through a short cache. Same design as LFT00258 and ACD00308 in
    Web-APIs, without the promo fields.

    A single row (pk forced to 1). Every field is NULLABLE / blank: a blank field falls back to the cfg() secret
    store (control-plane push) and then the Django settings default, so admins override only what they want.
    Saving/deleting clears the config cache so a change takes effect within ~a minute with no redeploy. A 0 is a
    real override (e.g. floor_mint_daily_per_ip=0 disables the per-IP cap)."""

    ENFORCEMENT_CHOICES = (("off", "off"), ("monitor", "monitor"), ("enforce", "enforce"))

    # Play-Integrity failure handling: off / monitor / enforce. Blank = store/settings.
    enforcement_mode = models.CharField(
        max_length=16, null=True, blank=True, choices=ENFORCEMENT_CHOICES)
    # HTTP status for a transient "could not verify with Google" (retryable), kept distinct from 503 and 403.
    integrity_unavailable_status = models.PositiveIntegerField(null=True, blank=True)
    # Floor (failing-integrity / LIMITED tier): per-install daily cap on calls that reach Audius.
    limited_daily_request_limit = models.PositiveIntegerField(null=True, blank=True)
    # Anti-rotation: distinct failing-integrity install_ids that may mint a floor session per IP per UTC day (0 disables).
    floor_mint_daily_per_ip = models.PositiveIntegerField(null=True, blank=True)

    updated_at = models.DateTimeField(auto_now=True)

    _OVERRIDE_FIELDS = (
        "enforcement_mode",
        "integrity_unavailable_status",
        "limited_daily_request_limit",
        "floor_mint_daily_per_ip",
    )

    class Meta:
        db_table = "vdm00138_play_integrity_config"
        verbose_name = "Video Downloader App - Mesh play-integrity config"
        verbose_name_plural = "Video Downloader App - Mesh play-integrity config"

    def __str__(self):
        return "Video Downloader App - Mesh play-integrity config"

    def _clear_cache(self):
        cache.delete("vdm00138:pi_cfg")

    def save(self, *args, **kwargs):
        self.pk = 1  # enforce a single row
        super().save(*args, **kwargs)
        self._clear_cache()

    def delete(self, *args, **kwargs):
        super().delete(*args, **kwargs)
        self._clear_cache()

    def as_overrides(self):
        return {f: getattr(self, f) for f in self._OVERRIDE_FIELDS}


class VDM00138SavedAnswer(models.Model):
    """VDM00138: our saved copy of one Audius answer, served when Audius cannot be asked (vdm00138_audius.py) and kept
    current by the weekly refresh (vdm00138_refresh.py). Written only while VDM00138_STORE_RESPONSES is on.

    `cache_key` is the hash of the request (resource + id + validated parameters). A pinned row belongs to the fixed list
    and exists before its first answer, so `payload` and `fetched_at` start empty."""

    cache_key = models.CharField(max_length=64, unique=True)
    resource = models.CharField(max_length=32)              # key of vdm00138_audius.RESOURCES
    target = models.CharField(max_length=50, blank=True)    # id or handle in the path
    params = models.JSONField(default=list)                 # [[name, value], ...]
    payload = models.JSONField(null=True)                   # Audius's `data` without wallets and media links
    pinned = models.BooleanField(default=False)
    hits = models.PositiveIntegerField(default=0)           # live user requests: the refresh takes the most asked first
    fetched_at = models.DateTimeField(null=True)
    checked_at = models.DateTimeField(db_index=True)

    class Meta:
        db_table = "vdm00138_saved_answer"
        indexes = [models.Index(fields=["-pinned", "-hits", "id"], name="vdm00138_refresh_order")]

    def __str__(self):
        return f"{self.resource} {self.target}".strip()


class VDM00138Artist(models.Model):
    """VDM00138: an Audius artist whose country we know, so that users see the music of their own country first
    (vdm00138_catalog.py). Added once by `import_vdm00138_artists`; the songs are kept current by the weekly refresh."""

    audius_id = models.CharField(max_length=50, unique=True)
    handle = models.TextField(blank=True)
    name = models.TextField(blank=True)
    location = models.TextField(blank=True)                 # as the artist typed it on Audius
    country = models.CharField(max_length=2, db_index=True)  # ISO 3166-1 alpha-2, uppercase
    checked_at = models.DateTimeField(null=True, db_index=True)     # last time the songs were asked from Audius

    class Meta:
        db_table = "vdm00138_artist"
        verbose_name = "Video Downloader App - Mesh artist"
        verbose_name_plural = "Video Downloader App - Mesh artists"

    def __str__(self):
        return f"{self.name} ({self.country})"


class VDM00138Track(models.Model):
    """VDM00138: one playable song of a VDM00138Artist. `country` repeats the artist's, so that one index serves the
    filter and the order of a country list."""

    audius_id = models.CharField(max_length=50, unique=True)
    artist = models.ForeignKey(VDM00138Artist, on_delete=models.CASCADE, related_name="tracks")
    country = models.CharField(max_length=2)
    genre = models.TextField(blank=True)
    play_count = models.BigIntegerField(default=0)
    released_at = models.DateTimeField()
    payload = models.JSONField()                            # Audius's track without wallets and media links
    checked_at = models.DateTimeField()

    class Meta:
        db_table = "vdm00138_track"
        indexes = [
            models.Index(fields=["country", "-play_count"], name="vdm00138_country_plays"),
            models.Index(fields=["country", "-released_at"], name="vdm00138_country_new"),
            models.Index(fields=["country", "genre", "-play_count"], name="vdm00138_genre_plays"),
            models.Index(fields=["country", "genre", "-released_at"], name="vdm00138_genre_new"),
        ]

    def __str__(self):
        return f"{self.audius_id} ({self.country})"


class VDM00138DailyCalls(models.Model):
    """VDM00138: Audius calls made per UTC day. Audius limits a rolling 30-day window, so the days are added up
    (vdm00138_budget.py)."""

    day = models.DateField(unique=True)
    user_calls = models.PositiveIntegerField(default=0)
    refresh_calls = models.PositiveIntegerField(default=0)

    class Meta:
        db_table = "vdm00138_daily_calls"
        verbose_name = "Video Downloader App - Mesh Audius calls"
        verbose_name_plural = "Video Downloader App - Mesh Audius calls"

    def __str__(self):
        return f"{self.day} users={self.user_calls} refresh={self.refresh_calls}"
