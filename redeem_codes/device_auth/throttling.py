"""Per-IP throttles for the unsigned enrollment endpoints of a project.

Rates come from settings (`<ID>_ENROLL_CHALLENGE_RATE`, `<ID>_ENROLL_RATE`) so no global DRF throttle configuration is
touched. Counters live in the default cache (Redis in production, so the limit is shared across workers) and are scoped by
project, so one app's enrollment traffic never throttles another app.
"""
from functools import lru_cache

from rest_framework.throttling import SimpleRateThrottle


class _IPRateThrottle(SimpleRateThrottle):
    project = None
    setting_name = ""
    default_rate = "20/hour"

    def get_rate(self):
        return self.project.setting(self.setting_name, self.default_rate)

    def get_cache_key(self, request, view):
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


@lru_cache(maxsize=None)
def throttles_for(project):
    """(EnrollChallengeThrottle, EnrollThrottle) classes of one project."""
    challenge = type(f"{project.id}EnrollChallengeThrottle", (_IPRateThrottle,), dict(
        project=project, scope=f"{project.slug}_enroll_challenge",
        setting_name="ENROLL_CHALLENGE_RATE", default_rate="60/hour",
    ))
    enroll = type(f"{project.id}EnrollThrottle", (_IPRateThrottle,), dict(
        project=project, scope=f"{project.slug}_enroll",
        setting_name="ENROLL_RATE", default_rate="20/hour",
    ))
    return challenge, enroll
