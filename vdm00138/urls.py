"""Routes of every AI proxy project. Add each project's attest and endpoint routes here."""

from .vdm00138_views import urlpatterns as vdm00138_urlpatterns

urlpatterns = [
    # VDM00138 Video Downloader App - Mesh (Android): Audius music. See vdm00138/vdm00138_*.py.
    *vdm00138_urlpatterns,
]
