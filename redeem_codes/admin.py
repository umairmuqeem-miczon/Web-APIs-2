"""Django admin of the shared redeem-code engine: the per-project code + switch, and the enrolled devices."""

from django.contrib import admin

from .models import Device, RedeemConfig
from .projects import PROJECTS


@admin.register(RedeemConfig)
class RedeemConfigAdmin(admin.ModelAdmin):
    """One row per project: its static redeem code and its ON/OFF switch. Changes apply immediately (no redeploy)."""

    list_display = ("project", "enabled", "code_hint", "redeem_count", "last_redeemed_at", "updated_at")
    list_filter = ("enabled",)
    readonly_fields = ("redeem_count", "last_redeemed_at", "updated_at")
    fields = ("project", "code", "enabled", "redeem_count", "last_redeemed_at", "updated_at")

    @admin.display(description="Code")
    def code_hint(self, obj):
        code = obj.code or ""
        return (code[:2] + "*" * max(len(code) - 2, 0)) if code else "(not set)"

    def get_readonly_fields(self, request, obj=None):
        # The project of an existing row never changes (a code belongs to exactly one app).
        base = list(super().get_readonly_fields(request, obj))
        return base + ["project"] if obj is not None else base

    def has_add_permission(self, request):
        return RedeemConfig.objects.count() < len(PROJECTS)

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    """Support view of enrolled app installs. Devices are created only by the enrollment endpoint (never by hand); the
    useful action here is blocking a device that is being abused, which makes every request it signs fail."""

    list_display = (
        "id", "project", "status", "security_level", "attestation_verified",
        "hardware_backed", "last_seen_at", "request_count",
    )
    list_filter = ("project", "status", "security_level", "attestation_verified", "hardware_backed")
    search_fields = ("id", "public_key_fingerprint")
    ordering = ("-enrolled_at",)
    actions = ("block_devices", "unblock_devices")

    def get_readonly_fields(self, request, obj=None):
        # Only `status` / `block_reason` are meant to be edited.
        return [
            f.name for f in Device._meta.get_fields()
            if f.concrete and f.name not in ("status", "block_reason")
        ]

    def has_add_permission(self, request):
        return False

    @admin.action(description="Block selected devices")
    def block_devices(self, request, queryset):
        queryset.update(status="blocked")

    @admin.action(description="Re-activate selected devices")
    def unblock_devices(self, request, queryset):
        queryset.update(status="active", block_reason=None)
