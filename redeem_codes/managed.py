"""
Adapter that turns a DB-backed ``ManagedRedeemProject`` row into the same
read-only ``project`` object the engine expects (see projects.py), so every
view, auth, limiter and throttle path works unchanged for managed projects.

Managed projects have no ``<ID>_*`` Django settings, so ``setting()`` returns
the default — i.e. the engine's monitor-mode device-auth defaults apply, exactly
as for a static project that defines no ``<ID>_DEVICE_AUTH``.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class ManagedProject:
    id: str        # project key; also the RedeemConfig / Device scope
    slug: str      # URL prefix /api/promo/<slug>/
    scheme: str    # canonical-string signing prefix, unique per project
    name: str

    def setting(self, name, default=None):
        # No per-project Django settings for managed projects; config is the DB
        # row (code/enabled via RedeemConfig) plus the engine defaults.
        return default

    @property
    def prefix(self) -> str:
        return f"/api/promo/{self.slug}/"


def load_managed_project(slug):
    """Return the ``ManagedProject`` for an active slug, or None. Cheap, per-request."""
    from redeem_codes.models import ManagedRedeemProject

    row = (
        ManagedRedeemProject.objects
        .filter(slug=slug, active=True)
        .only("project_key", "slug", "scheme", "name")
        .first()
    )
    if row is None:
        return None
    return ManagedProject(id=row.project_key, slug=row.slug, scheme=row.scheme, name=row.name)
