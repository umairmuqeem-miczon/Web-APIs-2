from django.contrib import admin

from backend_secrets.models import BackendSecret, BackendSecretApplyState


@admin.register(BackendSecret)
class BackendSecretAdmin(admin.ModelAdmin):
    # Never expose the ciphertext or wrapped DEK in the admin.
    list_display = ("key", "project_key", "environment", "is_live", "is_file", "updated_at")
    list_filter = ("environment", "is_live", "is_file")
    search_fields = ("key", "project_key")
    exclude = ("ciphertext", "wrapped_dek")
    readonly_fields = ("project_key", "environment", "key", "is_file", "filename", "updated_at")


@admin.register(BackendSecretApplyState)
class BackendSecretApplyStateAdmin(admin.ModelAdmin):
    list_display = ("project_key", "environment", "last_version", "last_reroll", "last_applied_at")
    list_filter = ("environment", "last_reroll")
    search_fields = ("project_key",)
    readonly_fields = ("project_key", "environment", "last_content_hash", "last_version",
                       "last_applied_at", "last_reroll")
