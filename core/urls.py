"""
URL configuration for core project.

Project endpoints live in genora_proxy/urls.py; every other app is mounted here under its own prefix.
"""
from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView, SpectacularSwaggerView

import core.schema  # noqa: F401 -- registers the HmacAuth security scheme extension
from redeem_codes.urls import project_paths as redeem_project_paths

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/', include('generic_apis.urls')),

    # TaskZone-managed redeem projects: dynamic /api/promo/<slug>/ + internal sync.
    path('', include('redeem_codes.managed_urls')),

    # TaskZone secret push: internal /api/_internal/secrets/upsert.
    path('', include('backend_secrets.urls')),

    path('', include('genora_proxy.urls')),

    # API schema and documentation
    path('api/schema/', SpectacularAPIView.as_view(), name='schema'),
    path('api/docs/', SpectacularSwaggerView.as_view(url_name='schema'), name='swagger-ui'),
    path('api/redoc/', SpectacularRedocView.as_view(url_name='schema'), name='redoc'),
]

if settings.DEBUG:
    urlpatterns += static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)

# Configure Admin Titles
admin.site.site_header = "Web-Apis2 Admin Panel"
admin.site.site_title = "Web-Apis2 Administration"
admin.site.index_title = "Web-Apis2 Admin Panel"

# Redeem-code projects (redeem_codes/projects.py): one /api/<slug>/ prefix each, same engine.
urlpatterns += redeem_project_paths()
