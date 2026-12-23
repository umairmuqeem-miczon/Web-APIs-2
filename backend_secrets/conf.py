"""
Runtime config accessor for consumers migrating to the live secret store.

Read a secret **live** from the envelope-encrypted store (pushed from the control
plane), falling back to the existing Django setting / env value when it isn't in
the store or the store can't be read. This is the ONLY thing consumer code needs
to import to go live:

    from backend_secrets.conf import cfg
    mode = cfg("AFA00351_PLAY_INTEGRITY_ENFORCEMENT_MODE", project_key="AFA00351", default="monitor")

Design guarantees (why this is safe to drop into critical request paths):
- **Store miss → settings fallback.** A key not yet pushed (or a shared/untraceable
  key that is never managed here) returns exactly today's value. Nothing changes
  until a value is actually delivered.
- **Any store/KEK/crypto error → settings fallback.** The store is never a hard
  runtime dependency; a vault problem can't break a live API.
- **Observable.** When a *managed* key (``project_key`` given) is served from the
  fallback, that's a delivery gap — logged so it never silently masks a failed push.

``project_key`` is REQUIRED for correctness on a multi-tenant backend (each app's
secrets are stored under its own project code); pass the app's code explicitly.
"""
from __future__ import annotations

import logging

from django.conf import settings

from backend_secrets.store import get_secret, get_secret_file, get_secret_json

logger = logging.getLogger(__name__)

_UNSET = object()

# Deterministic SECOND candidate for cfg(): the canonical ``<PROJECT>_<PROVIDER>_API_KEY``
# store name. The control plane (TaskZone) sometimes stores a key under this short
# canonical form while the code passes a longer, app-descriptive name — or the reverse.
# Trying BOTH names — each an EXACT, project-scoped match, in a fixed order (passed name
# first, canonical second) — lets a key resolve from the store whichever spelling was
# used, with NO fuzzy/substring matching (which could serve the wrong secret). It is at
# most one extra store read, only on a miss, and never changes what an exact hit returns.
_PROVIDER_CANON = (
    (("_OPEN_AI", "OPEN_AI", "OPENAI", "OpenAI"), "OPENAI"),
    (("GEMINI", "Gemini"), "GEMINI"),
    (("KLING", "Kling"), "KLING"),
    (("INWORLD", "Inworld"), "INWORLD"),
    (("ELEVENLABS", "ElevenLabs", "ELEVEN_LABS"), "ELEVENLABS"),
    (("FOTOR", "Fotor"), "FOTOR"),
    (("HUME", "Hume"), "HUME"),
)


def _canonical_store_candidate(name, project_key):
    """``<project_key>_<PROVIDER>_API_KEY`` (or ``_SECRET_KEY`` for a secret half), or None.

    Returns None without a project_key and when no single provider token is present. The
    ``_SECRET_KEY`` suffix for a secret-pair name keeps the two halves distinct, so the
    secret never resolves to the API key or vice-versa.
    """
    if not project_key:
        return None
    suffix = "SECRET_KEY" if "SECRET" in name.upper() else "API_KEY"
    for tokens, canon in _PROVIDER_CANON:
        if any(t in name for t in tokens):
            cand = "{0}_{1}_{2}".format(project_key, canon, suffix)
            return cand if cand != name else None
    return None


def cfg(name, project_key=None, default=None):
    """Live value from the store, else the existing ``settings.<name>`` (or ``default``)."""
    def _read(key):
        try:
            return get_secret(key, project_key=project_key)
        except Exception:  # noqa: BLE001 — a vault issue must never break the caller
            logger.warning("backend_secrets: store read failed for %s; using settings fallback",
                           key, exc_info=True)
            return None

    value = _read(name)
    if value is None:
        # Same key under the canonical <PROJECT>_<PROVIDER>_API_KEY spelling, if different.
        candidate = _canonical_store_candidate(name, project_key)
        if candidate is not None:
            value = _read(candidate)
    if value is not None:
        return value
    if project_key:
        # A managed key served from env means delivery didn't land — surface it.
        logger.info("backend_secrets: '%s' (project %s) served from settings fallback (not in store)",
                    name, project_key)
    fallback = getattr(settings, name, _UNSET)
    return default if fallback is _UNSET else fallback


def cfg_json(name, project_key=None, default=None):
    """A file secret parsed as JSON (service-account creds), else ``default``.

    Note: callers that must keep reading creds *by path* should NOT use this — they
    rely on the file being materialised to disk at its existing path instead.
    """
    try:
        data = get_secret_json(name, project_key=project_key)
    except Exception:  # noqa: BLE001
        logger.warning("backend_secrets: json store read failed for %s; using default", name, exc_info=True)
        data = None
    return data if data is not None else default


def cfg_file(name, project_key=None):
    """A file secret's decrypted bytes from the store, else None (caller falls back)."""
    try:
        return get_secret_file(name, project_key=project_key)
    except Exception:  # noqa: BLE001
        logger.warning("backend_secrets: file store read failed for %s", name, exc_info=True)
        return None


_TRUE_TOKENS = frozenset({"1", "true", "yes", "on", "enforce"})
_FALSE_TOKENS = frozenset({"0", "false", "no", "off", "monitor", ""})


def cfg_bool(name, project_key=None, default=False):
    """Live boolean from the store, else the existing setting / ``default``.

    Same store-first, settings-fallback contract as :func:`cfg`, but coerces the
    stored value (which arrives as text) to a real bool: '1'/'true'/'yes'/'on'/
    'enforce' -> True; '0'/'false'/'no'/'off'/'monitor'/'' -> False. An already-bool
    value is returned as-is; an unrecognised string falls back to ``default`` rather
    than guessing (so a typo can never silently flip enforcement on or off).
    """
    raw = cfg(name, project_key=project_key, default=_UNSET)
    if raw is _UNSET or raw is None:
        return bool(default)
    if isinstance(raw, bool):
        return raw
    token = str(raw).strip().lower()
    if token in _TRUE_TOKENS:
        return True
    if token in _FALSE_TOKENS:
        return False
    return bool(default)
