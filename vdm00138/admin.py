from django.contrib import admin

from .models import DeviceUsage, VDM00138Artist, VDM00138DailyCalls, VDM00138PlayIntegrityConfig


@admin.register(DeviceUsage)
class DeviceUsageAdmin(admin.ModelAdmin):
    """
    Admin panel for per-device daily AI usage counters.

    Read-only by design — these rows are populated by the metering helpers
    in vdm00138/v2_quota.py and shouldn't be hand-edited. If you need
    to reset a user's quota, change reset_date to a day in the past (or just
    delete the row — it will be re-created on the next request).
    """

    list_display = (
        "device_id",
        "text_count",
        "image_count",
        "reset_date",
        "updated_at",
        "created_at",
    )
    list_filter = (
        "reset_date",
    )
    search_fields = (
        "device_id",
    )
    ordering = ("-updated_at",)
    readonly_fields = (
        "created_at",
        "updated_at",
    )
    list_per_page = 50
    date_hierarchy = "reset_date"

    fieldsets = (
        ("Device", {
            "fields": ("device_id",),
        }),
        ("Daily counters", {
            "fields": ("text_count", "image_count", "reset_date"),
            "description": (
                "Counters reset automatically on the first request of a new "
                "UTC day. To reset early, change reset_date to a past date "
                "or delete the row (it will be re-created on next request)."
            ),
        }),
        ("Timestamps", {
            "fields": ("created_at", "updated_at"),
            "classes": ("collapse",),
        }),
    )


@admin.register(VDM00138PlayIntegrityConfig)
class VDM00138PlayIntegrityConfigAdmin(admin.ModelAdmin):
    """Runtime-tunable VDM00138 (Video Downloader App - Mesh) Play-Integrity settings: the failure-handling mode, the
    failing-device floor and its per-IP anti-rotation cap.

    A single row: edit and save; changes take effect within ~a minute (the cache is cleared on save) with no
    redeploy. Leave a field BLANK to use the control-plane / settings default; set 0 to disable a cap (e.g.
    floor_mint_daily_per_ip=0 turns off the per-IP cap). Read by vdm00138.vdm00138_config.get_vdm00138_pi_config().
    """

    list_display = (
        "__str__",
        "enforcement_mode",
        "limited_daily_request_limit",
        "floor_mint_daily_per_ip",
        "updated_at",
    )
    readonly_fields = ("updated_at",)

    fieldsets = (
        ("Play-Integrity failure handling: blank = store/settings default", {
            "fields": ("enforcement_mode", "integrity_unavailable_status"),
        }),
        ("Failing devices: daily calls that reach Audius, per install: blank = default", {
            "fields": ("limited_daily_request_limit",),
        }),
        ("Anti-rotation (floor): distinct install_ids per IP/day; 0 disables", {
            "fields": ("floor_mint_daily_per_ip",),
        }),
        ("Timestamps", {"fields": ("updated_at",), "classes": ("collapse",)}),
    )

    def has_add_permission(self, request):
        # Singleton: only allow adding the row if none exists yet.
        return not VDM00138PlayIntegrityConfig.objects.exists()


@admin.register(VDM00138DailyCalls)
class VDM00138DailyCallsAdmin(admin.ModelAdmin):
    """Audius calls per day (users and weekly refresh). Read-only: the numbers protect the 500,000-call plan limit."""

    list_display = ("day", "user_calls", "refresh_calls")
    ordering = ("-day",)
    list_per_page = 31

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(VDM00138Artist)
class VDM00138ArtistAdmin(admin.ModelAdmin):
    """Artists with a known country. Read-only: filled by `import_vdm00138_artists`, songs by the weekly refresh."""

    list_display = ("name", "country", "location", "checked_at")
    list_filter = ("country",)
    search_fields = ("name", "handle")
    ordering = ("country", "name")
    list_per_page = 50

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
