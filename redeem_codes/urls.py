"""
URL routes of the shared redeem-code engine, one prefix per project (see projects.py), mounted by core/urls.py.

    POST /api/<slug>/auth/challenge   one-time enrollment challenge   (unsigned, throttled by IP)
    POST /api/<slug>/auth/enroll      register the device key         (unsigned, throttled by IP)
    POST /api/<slug>/redeem           check the redeem code           (device-signed)
    GET  /api/<slug>/status           is redeeming available?         (device-signed)
"""

from django.urls import include, path

from .projects import PROJECTS
from .views.device import make_device_views
from .views.redeem import make_redeem_views


def project_urlpatterns(project):
    challenge_view, enroll_view = make_device_views(project)
    redeem_view, status_view = make_redeem_views(project)
    return [
        path("auth/challenge", challenge_view.as_view(), name="auth-challenge"),
        path("auth/enroll", enroll_view.as_view(), name="auth-enroll"),
        path("redeem", redeem_view.as_view(), name="redeem"),
        path("status", status_view.as_view(), name="status"),
    ]


def project_paths(projects=PROJECTS):
    """One `path('api/<slug>/', include(...))` per registered project, each in its own URL namespace."""
    return [
        path(f"api/{p.slug}/", include((project_urlpatterns(p), f"redeem_{p.slug}"), namespace=f"redeem_{p.slug}"))
        for p in projects
    ]
