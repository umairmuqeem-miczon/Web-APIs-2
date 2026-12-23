"""
Live Google service-account credentials from the encrypted secret store.

Reads the service-account JSON from the store (pushed from the control plane),
building the google ``Credentials`` from the decrypted bytes **in memory** and
rebuilding only when those bytes change — so a rotated key goes live **without a
redeploy or a process restart** (within the store's cache TTL), the same way API
keys do.

It never becomes a hard dependency: on a store miss, an unreadable store, or
invalid stored JSON, it **falls back to ``from_service_account_file`` on the
existing on-disk path** — so current deployments are undisturbed and a store/KEK
outage cannot break authentication. Every read, store and file alike, is wrapped,
so the helper returns ``None`` (never raises) when no source yields a usable key;
the caller then reuses its last-known credentials or raises its own "not
configured" error, exactly as before.

Performance: ``get_secret_file`` is already TTL-cached per process (single indexed
lookup), so the hot path is a cached-bytes read + a sha256 compare + a dict hit.
The built ``Credentials`` object is reused while the bytes are unchanged, so the
caller's token refresh is preserved; a rotation triggers exactly one rebuild.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading

from google.oauth2 import service_account

from backend_secrets.store import get_secret_file

logger = logging.getLogger(__name__)

_cache: dict = {}          # (project_key, name, scopes) -> (sha256_hex, Credentials)
_lock = threading.Lock()


def service_account_credentials(name, project_key, scopes, fallback_path=""):
    """Return google ``service_account.Credentials`` for ``name``.

    Store value first (live, cache-busted on change); otherwise the file at
    ``fallback_path`` (today's behaviour). Returns ``None`` only when neither
    source yields a usable key.
    """
    scope_key = tuple(scopes or ())

    data = None
    try:
        data = get_secret_file(name, project_key=project_key)
    except Exception:  # noqa: BLE001 — a store/KEK problem must never break auth
        logger.warning("backend_secrets: credential store read failed for %s; using file fallback",
                        name, exc_info=True)

    if data:
        digest = hashlib.sha256(data).hexdigest()
        ck = (project_key, name, scope_key)
        with _lock:
            hit = _cache.get(ck)
            if hit is not None and hit[0] == digest:
                return hit[1]
        try:
            info = json.loads(data.decode("utf-8"))
            creds = service_account.Credentials.from_service_account_info(info, scopes=list(scope_key))
            with _lock:
                _cache[ck] = (digest, creds)
            return creds
        except Exception:  # noqa: BLE001 — a bad stored blob must not break auth
            logger.warning("backend_secrets: stored credential for %s is unusable; using file fallback",
                            name, exc_info=True)

    if fallback_path:
        try:
            return service_account.Credentials.from_service_account_file(fallback_path, scopes=list(scope_key))
        except Exception:  # noqa: BLE001 — a missing/unreadable fallback file must not break auth
            logger.warning("backend_secrets: file fallback for %s at %s failed; reusing last-known credentials",
                            name, fallback_path, exc_info=True)
    return None


def reset_cache() -> None:
    """Drop the in-process credential cache (tests / forced rotation)."""
    with _lock:
        _cache.clear()
