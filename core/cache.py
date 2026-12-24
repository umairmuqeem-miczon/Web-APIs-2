"""
Production-grade Redis cache with automatic LocMem fallback.

Why this exists
---------------
The default `django.core.cache.backends.redis.RedisCache` raises
`redis.exceptions.ConnectionError` whenever Redis is unreachable —
which propagates as a 500 to clients. In multi-app deployments (where
the cache is used by HMAC nonce protection across every project in
`vdm00138`) a transient Redis blip would take the entire API
down. Not acceptable.

`ResilientRedisCache`:
    * Tries Redis first (normal path — full functionality).
    * On any Redis-side exception (connection lost, DNS hiccup, timeout,
      Redis crashed/restarting), transparently falls through to an
      in-process LocMemCache.
    * Logs the first failure within a window so monitoring catches the
      outage, but doesn't spam the log on every subsequent request.
    * Never propagates ConnectionError / TimeoutError to callers.

Behavior under different Redis states
-------------------------------------
    Redis healthy:
        ✓ shared cache across all workers/services (normal behavior)
        ✓ HMAC nonce-replay protection is GLOBAL
        ✓ ~0.3 ms per cache op

    Redis briefly unreachable (network blip, container restart):
        ⚠ falls back to per-worker LocMemCache for the duration
        ⚠ HMAC nonce replay protection becomes PER-WORKER (degraded
          but not absent — attacker would need to hit the same worker
          twice within 10 minutes)
        ⚠ no user-facing 500s
        ⚠ warning logged
        ✓ auto-recovers when Redis comes back (next cache op succeeds
          against Redis, no manual intervention)

    Redis permanently down:
        ⚠ continues serving from LocMemCache indefinitely
        ⚠ logs warning at most once per 60 seconds per worker
        ✓ entire API stays alive

Connection-pool tuning
----------------------
* `socket_connect_timeout = 2s` — fail-fast on dead Redis instead of
  hanging the request for the default 30+ seconds.
* `socket_timeout = 2s` — per-operation ceiling.
* `socket_keepalive = True` — survives idle network paths.
* `retry_on_timeout = True` — built-in single-blip retry in redis-py.
* `health_check_interval = 30s` — proactive PING; catches dead
  connections before the application notices.
"""

from __future__ import annotations

import logging
import os
import time

# Per-worker Redis connection-pool ceiling. Each Uvicorn/Celery worker keeps its
# own pool; bounding it stops a traffic spike (or a slow Redis) from opening an
# unbounded number of sockets and exhausting Redis `maxclients` or the worker's
# file descriptors. Sized to (threads per worker + headroom); override per host
# with REDIS_MAX_CONNECTIONS. 0 = unbounded (redis-py default).
try:
    _REDIS_MAX_CONNECTIONS = int(os.environ.get("REDIS_MAX_CONNECTIONS", "50"))
except ValueError:
    _REDIS_MAX_CONNECTIONS = 50

from django.core.cache.backends.base import DEFAULT_TIMEOUT
from django.core.cache.backends.locmem import LocMemCache
from django.core.cache.backends.redis import RedisCache, RedisCacheClient

try:
    from redis.exceptions import (
        ConnectionError as RedisConnectionError,
        ResponseError as RedisResponseError,
        TimeoutError as RedisTimeoutError,
    )
except ImportError:  # pragma: no cover
    # redis-py isn't installed in some dev environments; create stubs so
    # imports of this module don't break.
    class RedisConnectionError(Exception): ...
    class RedisResponseError(Exception): ...
    class RedisTimeoutError(Exception): ...


logger = logging.getLogger(__name__)

# How often to emit a "falling back" warning per worker. Prevents log
# spam during a multi-minute Redis outage.
_FALLBACK_LOG_INTERVAL_SECONDS = 60

# Transient errors we consider "Redis unavailable" — any of these
# triggers the LocMem fallback path.
_REDIS_FAILURE_EXCEPTIONS = (
    RedisConnectionError,
    RedisTimeoutError,
    RedisResponseError,
    OSError,            # DNS resolution failure, socket errors
)


class _TunedRedisCacheClient(RedisCacheClient):
    """RedisCacheClient with hard timeouts and keepalive baked in.

    Overrides the connection-pool factory so every connection has a
    bounded blocking time. Without this, redis-py uses no timeout by
    default — meaning a hung connection blocks the worker indefinitely.
    """

    def _get_connection_pool(self, write):
        pool = super()._get_connection_pool(write)
        # Mutate the existing pool's connection kwargs so any new
        # connection inherits the tuned values.
        pool.connection_kwargs.update({
            "socket_connect_timeout": 2.0,
            "socket_timeout": 2.0,
            "socket_keepalive": True,
            "retry_on_timeout": True,
            "health_check_interval": 30,
        })
        # Bound the pool so a spike can't open unlimited sockets to Redis.
        if _REDIS_MAX_CONNECTIONS > 0:
            pool.max_connections = _REDIS_MAX_CONNECTIONS
        return pool


class ResilientRedisCache(RedisCache):
    """Drop-in replacement for `django.core.cache.backends.redis.RedisCache`
    that never raises on Redis failure — falls back to LocMem instead.

    Wire up in settings:

        CACHES = {
            "default": {
                "BACKEND": "core.cache.ResilientRedisCache",
                "LOCATION": "redis://redis:6379/0",
            }
        }
    """

    def __init__(self, server, params):
        super().__init__(server, params)
        # Tighten connection params on the underlying RedisCacheClient.
        # Done by class swap so we don't fight Django's init logic.
        self._class = _TunedRedisCacheClient
        # Per-worker in-process fallback. Stays in sync with whatever
        # Redis WAS holding only for keys this worker has touched —
        # that's by design (the alternative is no protection at all
        # when Redis is down).
        self._fallback: LocMemCache = LocMemCache("redis-fallback", {})
        # Rate-limit the "falling back" warning so logs stay readable.
        self._last_warning_at: float = 0.0

    # ─── Internal wrapper ────────────────────────────────────────────

    def _safe(self, op_name: str, *args, **kwargs):
        """Call the named operation on Redis; on Redis failure, fall
        through to the in-process LocMem fallback."""
        primary = getattr(super(), op_name)
        try:
            return primary(*args, **kwargs)
        except _REDIS_FAILURE_EXCEPTIONS as exc:
            self._maybe_warn(op_name, exc)
            secondary = getattr(self._fallback, op_name)
            try:
                return secondary(*args, **kwargs)
            except Exception:  # pragma: no cover
                # If even LocMem fails (shouldn't, but be paranoid),
                # return a neutral sentinel rather than crashing.
                logger.exception(
                    "ResilientRedisCache: both Redis and LocMem fallback failed for %s",
                    op_name,
                )
                return None

    def _maybe_warn(self, op_name: str, exc: Exception) -> None:
        now = time.monotonic()
        if now - self._last_warning_at < _FALLBACK_LOG_INTERVAL_SECONDS:
            return
        self._last_warning_at = now
        logger.warning(
            "Cache: Redis unavailable for op=%s — using LocMem fallback. "
            "Reason: %s: %s",
            op_name, type(exc).__name__, str(exc)[:200],
        )

    # ─── Cache API surface ───────────────────────────────────────────
    # Override every method that does I/O. Methods not listed inherit
    # from RedisCache and will simply raise as before — but Django's
    # cache framework only ever calls these.

    def add(self, key, value, timeout=DEFAULT_TIMEOUT, version=None):
        return self._safe("add", key, value, timeout, version)

    def get(self, key, default=None, version=None):
        return self._safe("get", key, default, version)

    def set(self, key, value, timeout=DEFAULT_TIMEOUT, version=None):
        return self._safe("set", key, value, timeout, version)

    def touch(self, key, timeout=DEFAULT_TIMEOUT, version=None):
        return self._safe("touch", key, timeout, version)

    def delete(self, key, version=None):
        return self._safe("delete", key, version)

    def get_many(self, keys, version=None):
        return self._safe("get_many", keys, version)

    def set_many(self, mapping, timeout=DEFAULT_TIMEOUT, version=None):
        return self._safe("set_many", mapping, timeout, version)

    def delete_many(self, keys, version=None):
        return self._safe("delete_many", keys, version)

    def has_key(self, key, version=None):
        return self._safe("has_key", key, version)

    def incr(self, key, delta=1, version=None):
        return self._safe("incr", key, delta, version)

    def decr(self, key, delta=1, version=None):
        return self._safe("decr", key, delta, version)

    def clear(self):
        # NOTE: clear() on LocMem only wipes this worker's fallback,
        # not other workers'. That's the expected limitation when Redis
        # is the source of truth and we're degraded.
        return self._safe("clear")
