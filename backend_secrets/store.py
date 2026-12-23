"""
The secrets-client: how backend app code reads secrets at RUNTIME, and how the
push endpoint writes them.

    from backend_secrets.store import get_secret
    api_key = get_secret("GEMINI_API_KEY")            # Tier 1, live, no redeploy

Reads are served from a small **in-process** TTL cache so the hot path does ~zero
crypto and zero DB work once warm. The cache is deliberately per-process and never
in shared Redis — decrypted plaintext must not land in a cache dump. A push
invalidates the writing process immediately; sibling gunicorn workers converge
within ``SECRET_STORE_CACHE_TTL`` seconds (default 60). That bounded staleness is
the cost of keeping plaintext out of Redis, and is well within "live, no redeploy".

File secrets: the value stored for the env-var KEY is its on-disk PATH (e.g.
``secrets/sa.json``); the bytes are materialised to ``SECRETS_DIR`` on push and can
be re-materialised from the encrypted store on boot via the management command.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Optional

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from backend_secrets.models import BackendSecret

logger = logging.getLogger(__name__)

_CACHE: dict = {}          # (project_key, env, key) -> (expiry_monotonic, value)
_FILE_CACHE: dict = {}     # (project_key, env, key) -> (expiry_monotonic, bytes|_MISS)
_LOCK = threading.Lock()
_MISS = object()           # cache a negative lookup too, to spare repeat DB hits


def _ttl() -> int:
    return int(getattr(settings, "SECRET_STORE_CACHE_TTL", 60))


def _default_project() -> str:
    return getattr(settings, "BACKEND_SECRET_PROJECT_KEY", "") or ""


def _default_env() -> str:
    return getattr(settings, "BACKEND_SECRET_ENVIRONMENT", "production") or "production"


def _secrets_dir() -> str:
    return getattr(settings, "SECRETS_DIR", os.path.join(getattr(settings, "BASE_DIR", "."), "secrets"))


# ── runtime read ──────────────────────────────────────────────────────────────
def get_secret(key: str, project_key: Optional[str] = None,
               environment: Optional[str] = None, default=None):
    """Return a Tier-1 (or any stored) secret's value, cached in-process.

    Falls back to ``default`` when the key is not in the store, so a gradual
    migration can do ``get_secret("X") or settings.X`` without breaking.
    """
    project_key = project_key or _default_project()
    environment = environment or _default_env()
    ck = (project_key, environment, key)

    now = time.monotonic()
    with _LOCK:
        hit = _CACHE.get(ck)
        if hit and hit[0] > now:
            value = hit[1]
            return default if value is _MISS else value

    row = (
        BackendSecret.objects
        .filter(project_key=project_key, environment=environment, key=key)
        .first()
    )
    value = _MISS if row is None else (row.filename_path() if row.is_file else row.get_value())

    with _LOCK:
        _CACHE[ck] = (now + _ttl(), value)
    return default if value is _MISS else value


# ── runtime read: file secrets served in-memory (no disk) ──────────────────────
def get_secret_file(key: str, project_key: Optional[str] = None,
                    environment: Optional[str] = None):
    """Return a file secret's decrypted BYTES straight from the store, cached
    in-process — so a credential JSON can be loaded without ever touching disk
    (e.g. ``from_service_account_info(get_secret_json(...))``).

    Resolves the same logical key for both storage shapes: (1) a file row whose
    ``key == key``; else (2) a text row ``key`` whose value is a path → its
    basename → the importer's ``__file__:<basename>`` bytes row. Returns None when
    not found. Bytes are cached in-process only (never in Redis).
    """
    project_key = project_key or _default_project()
    environment = environment or _default_env()
    ck = (project_key, environment, key)

    now = time.monotonic()
    with _LOCK:
        hit = _FILE_CACHE.get(ck)
        if hit and hit[0] > now:
            return None if hit[1] is _MISS else hit[1]

    data = _resolve_file_bytes(project_key, environment, key)
    with _LOCK:
        _FILE_CACHE[ck] = (now + _ttl(), _MISS if data is None else data)
    return data


def _resolve_file_bytes(project_key: str, environment: str, key: str):
    qs = BackendSecret.objects.filter(project_key=project_key, environment=environment)
    row = qs.filter(key=key, is_file=True).first()
    if row is None:
        # Bridge the importer's two-row credential: a text path row → __file__:<basename>.
        text = qs.filter(key=key, is_file=False).first()
        if text is not None:
            base = os.path.basename((text.get_value() or "").strip())
            if base:
                row = qs.filter(key=f"{_FILE_PREFIX}{base}", is_file=True).first()
    return row.get_file() if row is not None else None


def get_secret_json(key: str, project_key: Optional[str] = None,
                    environment: Optional[str] = None):
    """A file secret parsed as JSON (service-account creds etc.). None if absent/invalid."""
    import json
    data = get_secret_file(key, project_key, environment)
    if not data:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def invalidate(project_key: str, environment: str, key: str) -> None:
    with _LOCK:
        _CACHE.pop((project_key, environment, key), None)
        _FILE_CACHE.pop((project_key, environment, key), None)


def invalidate_all() -> None:
    with _LOCK:
        _CACHE.clear()
        _FILE_CACHE.clear()


def _invalidate_file_cache() -> None:
    """Clear the whole file-bytes cache. Files are few and change rarely, and a
    logical key maps to a different stored key via the bridge, so a full clear on
    any file change is simplest and correct (TTL bounds staleness otherwise)."""
    with _LOCK:
        _FILE_CACHE.clear()


# ── writes (called by the push endpoint) ──────────────────────────────────────
def upsert_text(project_key: str, environment: str, key: str, value: str, is_live: bool) -> None:
    """Store/replace a text secret envelope-encrypted and drop its cache entry."""
    row, _ = BackendSecret.objects.get_or_create(
        project_key=project_key, environment=environment, key=key,
    )
    row.is_live = bool(is_live)
    row.set_value(value)
    row.save()
    invalidate(project_key, environment, key)


def upsert_file(project_key: str, environment: str, filename: str, data: bytes, is_live: bool) -> str:
    """Store a file secret envelope-encrypted, materialise it to disk, return its path.

    The stored ``key`` for a file row is ``__file__:<filename>`` so it never
    collides with an env-var key; the env-var key that points at it is a normal
    text secret whose value is the path.
    """
    file_key = f"__file__:{filename}"
    row, _ = BackendSecret.objects.get_or_create(
        project_key=project_key, environment=environment, key=file_key,
    )
    row.is_live = bool(is_live)
    row.set_file(data, filename)
    row.save()
    path = _materialize(filename, data)
    invalidate(project_key, environment, file_key)
    return path


def _materialize(filename: str, data: bytes) -> str:
    """Atomically write file bytes into SECRETS_DIR; return the relative path."""
    base = _secrets_dir()
    os.makedirs(base, exist_ok=True)
    # Guard against path traversal from a pushed filename.
    safe = os.path.basename(filename)
    dest = os.path.join(base, safe)
    tmp = dest + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data or b"")
    os.replace(tmp, dest)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    return f"secrets/{safe}"


_FILE_PREFIX = "__file__:"


def apply_secrets(project_key: str, environment: str,
                  text_items, file_items) -> dict:
    """Apply a full push in bulk, writing ONLY the rows whose value actually changed.

    ``text_items``: iterable of ``(key, value, is_live)``.
    ``file_items``: iterable of ``(filename, data_bytes, is_live)`` (stored under
    ``__file__:<filename>``).

    One SELECT fetches every involved row; change detection compares DECRYPTED
    plaintext (envelope encryption re-randomises ciphertext, so ciphertext can't be
    diffed); new rows go through ``bulk_create`` and changed rows through
    ``bulk_update`` — a constant ~3 queries regardless of secret count, versus the
    old 2-per-key loop. Only changed keys are cache-invalidated, so unchanged
    secrets stay warm in every worker. Returns created/updated/changed counts.
    """
    text_items = list(text_items)
    file_items = list(file_items)
    file_keys = [f"{_FILE_PREFIX}{fn}" for fn, _, _ in file_items]
    involved = [k for k, _, _ in text_items] + file_keys
    if not involved:
        return {"created": 0, "updated": 0, "changed": 0}

    existing = {
        r.key: r for r in BackendSecret.objects.filter(
            project_key=project_key, environment=environment, key__in=involved,
        )
    }

    to_create: list = []
    to_update: list = []
    changed_keys: list = []
    files_to_write: list = []   # (filename, data) materialised after the DB commit
    now = timezone.now()

    # ── text secrets ──
    for key, value, is_live in text_items:
        value = "" if value is None else str(value)
        row = existing.get(key)
        if row is None:
            nr = BackendSecret(project_key=project_key, environment=environment,
                               key=key, is_live=bool(is_live), is_file=False)
            nr.set_value(value)
            to_create.append(nr)
            changed_keys.append(key)
            continue
        try:
            same = (not row.is_file) and row.is_live == bool(is_live) and row.get_value() == value
        except Exception:  # noqa: BLE001 — undecryptable row → treat as changed, rewrite
            same = False
        if not same:
            row.is_live = bool(is_live)
            row.set_value(value)
            row.updated_at = now           # bulk_update bypasses auto_now
            to_update.append(row)
            changed_keys.append(key)

    # ── file secrets ──
    for filename, data, is_live in file_items:
        data = data or b""
        key = f"{_FILE_PREFIX}{filename}"
        row = existing.get(key)
        changed = False
        if row is None:
            nr = BackendSecret(project_key=project_key, environment=environment,
                               key=key, is_live=bool(is_live))
            nr.set_file(data, filename)
            to_create.append(nr)
            changed = True
        else:
            try:
                same = (row.is_file and row.is_live == bool(is_live)
                        and row.filename == filename and row.get_file() == data)
            except Exception:  # noqa: BLE001
                same = False
            if not same:
                row.is_live = bool(is_live)
                row.set_file(data, filename)
                row.updated_at = now
                to_update.append(row)
                changed = True
        # Keep disk correct: always (re)write a changed file; also write an
        # unchanged one if it's missing on disk (e.g. a fresh container).
        dest = os.path.join(_secrets_dir(), os.path.basename(filename))
        if changed or not os.path.exists(dest):
            files_to_write.append((filename, data))
        if changed:
            changed_keys.append(key)

    with transaction.atomic():
        if to_create:
            BackendSecret.objects.bulk_create(to_create, batch_size=500)
        if to_update:
            BackendSecret.objects.bulk_update(
                to_update,
                ["is_live", "is_file", "filename", "ciphertext", "wrapped_dek", "updated_at"],
                batch_size=500,
            )

    # Side effects after the DB commit.
    for filename, data in files_to_write:
        _materialize(filename, data)
    for key in changed_keys:
        invalidate(project_key, environment, key)
    # A file's logical key maps to a different stored key via the bridge, so clear
    # the whole file-bytes cache when any file changed (files are few/rare).
    if any(k.startswith(_FILE_PREFIX) for k in changed_keys):
        _invalidate_file_cache()

    return {"created": len(to_create), "updated": len(to_update), "changed": len(changed_keys)}


def materialize_all_files(project_key: Optional[str] = None,
                          environment: Optional[str] = None) -> int:
    """Re-write every stored file secret to disk (deploy/boot recovery). Returns count."""
    project_key = project_key or _default_project()
    environment = environment or _default_env()
    n = 0
    qs = BackendSecret.objects.filter(
        project_key=project_key, environment=environment, is_file=True,
    )
    for row in qs.iterator():
        _materialize(row.filename, row.get_file())
        n += 1
    return n
