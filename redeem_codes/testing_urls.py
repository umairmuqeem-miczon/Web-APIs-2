"""The real URL configuration plus the routes of the sample projects (tests only)."""

from core.urls import urlpatterns as real_urlpatterns
from redeem_codes.testing_registry import SAMPLE_PROJECTS
from redeem_codes.urls import project_paths

urlpatterns = [*real_urlpatterns, *project_paths(SAMPLE_PROJECTS)]
