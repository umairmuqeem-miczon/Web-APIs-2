"""
Central, admin-overridable VDM00138 (Video Downloader App - Mesh) Play-Integrity config.

Every reviewer-safety / Google-tester knob resolves in one place, with a clear
precedence:

    admin row (VDM00138PlayIntegrityConfig, when that field is set)
        -> the cfg() secret store (control-plane push)
            -> the Django settings default.

The admin row is briefly cached (and the cache is cleared on save), so an edit in
the Django admin takes effect within ~a minute with no redeploy. A blank admin
field falls through to the store/settings; a 0 is a real override (e.g.
floor_mint_daily_per_ip=0 disables the per-IP cap).

This is the LFT00258 / ACD00308 design without the reviewer promo fields (this project has no promo code). Nothing
here is a hard dependency: any model/store error falls back to settings, so the live API can never be taken down by a
config read.
"""

import logging

from backend_secrets.conf import cfg
from django.core.cache import cache

logger = logging.getLogger(__name__)

PROJECT_KEY = "VDM00138"

# Must match VDM00138PlayIntegrityConfig._clear_cache() in models.py.
_CACHE_KEY = "vdm00138:pi_cfg"
_CACHE_TTL = 60  # seconds (bounded staleness; cleared immediately on admin save)

# (config field, cfg/settings name, caster, default). The cfg() call layers the
# control-plane store over the settings default; the admin row then overrides on top.
_SPEC = (
    ("enforcement_mode", "VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE", str, "enforce"),
    ("integrity_unavailable_status", "VDM00138_INTEGRITY_UNAVAILABLE_STATUS", int, 425),
    ("limited_daily_request_limit", "VDM00138_LIMITED_DAILY_REQUEST_LIMIT", int, 50),
    ("floor_mint_daily_per_ip", "VDM00138_FLOOR_MINT_DAILY_PER_IP", int, 200),
)


def cfg_int(name, default):
    """Integer from the cfg() store / settings (as PR00125): the store delivers text, and a value that is not a whole
    number yields `default` instead of failing every request that reads it."""
    value = cfg(name, project_key=PROJECT_KEY, default=default)
    try:
        return int(str(value).strip())
    except ValueError:
        logger.error("vdm00138: %s is not a whole number, using %s", name, default)
        return default


def _overrides():
    """The admin-row override dict (field -> value or None), briefly cached. Returns
    {} when no row exists or on any error (so the store/settings values stand)."""
    overrides = cache.get(_CACHE_KEY)
    if overrides is None:
        try:
            from .models import VDM00138PlayIntegrityConfig
            row = VDM00138PlayIntegrityConfig.objects.filter(pk=1).first()
            overrides = row.as_overrides() if row is not None else {}
        except Exception:
            logger.exception("vdm00138 pi config load failed; using store/settings")
            overrides = {}
        cache.set(_CACHE_KEY, overrides, _CACHE_TTL)
    return overrides


def get_vdm00138_pi_config():
    """All VDM00138 play-integrity knobs resolved (admin row -> store -> settings).

    Never raises: a bad store/model read falls back to the settings default for
    that field, so a config problem cannot break the live API."""
    resolved = {}
    for field, name, cast, default in _SPEC:
        try:
            resolved[field] = cast(cfg(name, project_key=PROJECT_KEY, default=default))
        except (TypeError, ValueError):
            resolved[field] = default
    # The admin row wins for any field that is actually set. A blank CharField saves
    # as "" and a blank integer as None; treat both as "not set" so they fall through.
    for field, value in (_overrides() or {}).items():
        if value in (None, "") or field not in resolved:
            continue
        resolved[field] = value
    return resolved


def pi_value(field, default=None):
    """One resolved knob by field name (admin row -> store -> settings)."""
    return get_vdm00138_pi_config().get(field, default)
