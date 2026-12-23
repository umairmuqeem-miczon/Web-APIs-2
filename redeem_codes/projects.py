"""
The registry of projects that use the shared redeem-code engine.

Every project gets its OWN everything: its own redeem code and ON/OFF switch (a row in `RedeemConfig`), its own enrolled
devices and enrollment challenges (rows scoped by `project`), its own signing prefix, its own wrong-guess counters, its own
replay-protection namespace and its own URL prefix. A code, a device key or a lockout from one project never has any effect
in another (see test_isolation.py).

Adding a project = one `Project(...)` line below + a settings block and env block named `<ID>_*` (copy an existing one in
core/settings.py and example.env) + a Swagger-visible URL prefix. No new code, tables or migrations.

Settings read for a project (all optional, with safe defaults):
    <ID>_REDEEM_CODE, <ID>_REDEEM_ENABLED            starting values before the admin row exists
    <ID>_MAX_WRONG_ATTEMPTS, <ID>_MAX_WRONG_ATTEMPTS_PER_IP, <ID>_ATTEMPT_WINDOW_SECONDS
    <ID>_DEVICE_AUTH                                 dict: ENFORCE_ATTESTATION, REQUIRE_HARDWARE_SECURITY, ...
    <ID>_ENROLL_CHALLENGE_RATE, <ID>_ENROLL_RATE     per-IP throttles of the unsigned enrollment endpoints
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Project:
    id: str        # project ID, also the Swagger tag and the settings prefix, e.g. "RDM00461"
    slug: str      # URL prefix /api/<slug>/ and cache namespace, e.g. "rdm"
    scheme: str    # signing prefix of the canonical string, unique per project, e.g. "RDM1"
    name: str      # display name used in docs and Swagger

    def setting(self, name, default=None):
        from django.conf import settings
        return getattr(settings, f"{self.id}_{name}", default)

    @property
    def prefix(self) -> str:
        return f"/api/{self.slug}/"


PROJECTS: tuple[Project, ...] = ()

BY_ID = {p.id: p for p in PROJECTS}
PROJECT_CHOICES = [(p.id, f"{p.id} {p.name}") for p in PROJECTS]

# Guard against a registry mistake that would silently merge two projects.
assert len({p.id for p in PROJECTS}) == len(PROJECTS)
assert len({p.slug for p in PROJECTS}) == len(PROJECTS)
assert len({p.scheme for p in PROJECTS}) == len(PROJECTS)
