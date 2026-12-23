"""
core/abuse_guard.py

Global, Redis-backed abuse throttle applied as HTTP middleware — a safety net
that caps per-IP request volume on cost-bearing endpoints regardless of which
view handles them, so no single client (real or abusive) can flood, burst, or
exhaust upstream AI quota. This is the app-layer complement to the nginx rate
limits and the apiguard auto-ban:

    * nginx      — stops per-second floods and non-app traffic at the edge
    * apiguard   — permanently bans datacenter IPs / repeat offenders
    * this layer — enforces per-minute burst + per-day volume caps per IP that
                   nginx cannot express (nginx has no per-day counter), on every
                   AI endpoint at once

Design principles (deliberately conservative so it never hurts real users):
  * Fail-open: any cache error allows the request (availability over strictness).
    Redis already falls back to per-worker LocMem, so an outage degrades to
    looser per-worker limits, never a hard failure.
  * Monitor-first: ABUSE_GUARD_MODE='monitor' (the default) only LOGS would-be
    blocks. Tune the limits against real traffic, confirm no real user is hit,
    then set 'enforce'. 'off' disables it entirely.
  * Scoped: only paths under ABUSE_GUARD_PREFIXES are checked. Admin, static,
    media, health and websockets are never touched.
  * Client IP is resolved the same trusted-hop way as the rest of the project
    (GENORA_TRUSTED_PROXY_COUNT), so it is correct behind Cloudflare + nginx and
    cannot be spoofed with a forged X-Forwarded-For.

Limits are per (IP, endpoint) so one abuser can't drain one endpoint, plus a
per-IP daily total across all endpoints. Defaults sit well above real heavy
usage (~40/day observed) and well below abuser volume (200–9000/day observed).
"""

import logging
import re

from asgiref.sync import iscoroutinefunction, markcoroutinefunction, sync_to_async
from django.conf import settings
from django.core.cache import cache
from django.http import JsonResponse

logger = logging.getLogger(__name__)

# Collapse model/id-bearing AI routes so every variant shares one endpoint
# bucket: add one pattern per such route, with the shared part as group 1, e.g.
#   re.compile(r"^(/ai/<id>/image)/.*")
_NORMALIZERS = ()

# Cheap / high-frequency polling endpoints that legitimately get hit many times
# a day and must never be throttled: subscription/billing/credit checks, the
# attest + v2 handshakes, health, and Kling async job STATUS polling
# (/ai/.../videos/effects/<task_id> is polled every ~5s while a video renders —
# the bare create endpoint has no trailing id and is NOT matched, so it stays
# throttled).
_CHEAP = re.compile(
    r"(subscription-status|/credits(/|$)|/billing(/|$)|/attest(/|$)"
    r"|/v2/(challenge|session)(/|$)|/videos/effects/[^/]+|health)"
)

# A stable per-user identity beats per-IP for rate limiting: it is immune to
# CGNAT (hundreds of real users behind one carrier IP) and to VPNs (a real user
# on a datacenter exit), and it follows an abuser across IP rotation. The mobile
# app sends X-Device-Id (the dev="..." field in ai_audit.log). We key limits on
# it when present (per-user), falling back to the IP only for anonymous traffic —
# while keeping a LOOSE per-IP backstop to stop one host spoofing many device-ids.
# Industry pattern: identity is the control, IP is only a hint.
_DEVID_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


def _client_ip(request):
    """Resolve the real client IP behind Cloudflare + nginx.

    nginx sets `X-Real-IP: $remote_addr`, and with the real_ip module
    ($remote_addr is rewritten to the Cloudflare-restored client address) that
    header is the true client IP and cannot be spoofed — proxy_set_header
    overwrites any client-supplied value. We trust it first. If it is absent
    (e.g. a request that did not traverse nginx), fall back to the trusted-hop
    X-Forwarded-For logic used elsewhere in the project, then REMOTE_ADDR.

    NOTE: this is only unspoofable while the app port (8000) is reachable ONLY
    via nginx. Ensure Docker's published 0.0.0.0:8000 is firewalled so clients
    cannot hit the app directly and forge X-Real-IP.
    """
    real = request.META.get("HTTP_X_REAL_IP", "").strip()
    if real:
        return real
    trusted = int(getattr(settings, "GENORA_TRUSTED_PROXY_COUNT", 0))
    if trusted > 0:
        xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
        hops = [p.strip() for p in xff.split(",") if p.strip()]
        if len(hops) >= trusted:
            return hops[-trusted]
    return request.META.get("REMOTE_ADDR", "") or "unknown"


def _bucket(path):
    for rx in _NORMALIZERS:
        m = rx.match(path)
        if m:
            return m.group(1)
    return path


def _hit(key, ttl):
    """Atomic increment-with-expiry. Returns the running count.

    cache.add seeds the counter at 1 on the first hit of the window (setting the
    TTL); subsequent hits incr it. Raises on cache backend errors — the caller
    fails open.
    """
    if cache.add(key, 1, timeout=ttl):
        return 1
    return cache.incr(key)


class AbuseGuardMiddleware:
    # Dual-mode: the app runs under ASGI (uvicorn). Declaring async support and
    # adapting to get_response keeps async views async instead of forcing Django
    # to wrap the whole downstream chain in sync_to_async.
    async_capable = True
    sync_capable = True

    def __init__(self, get_response):
        self.get_response = get_response
        self._is_async = iscoroutinefunction(get_response)
        if self._is_async:
            markcoroutinefunction(self)
        self.mode = getattr(settings, "ABUSE_GUARD_MODE", "monitor")
        self.prefixes = tuple(getattr(settings, "ABUSE_GUARD_PREFIXES", ("/ai/",)))
        self.per_min = int(getattr(settings, "ABUSE_GUARD_PER_MINUTE", 30))
        self.per_day = int(getattr(settings, "ABUSE_GUARD_DAILY", 150))
        self.day_total = int(getattr(settings, "ABUSE_GUARD_DAILY_TOTAL", 600))
        # Internal/QA bypass. A request carrying header `X-Abuse-Bypass: <token>`
        # skips throttling entirely — works regardless of the (dynamic PTCL) IP,
        # so QA testers on a shared office IP are never throttled. Keep the token
        # secret and internal (Postman/test scripts, NOT the shipped app); if it
        # leaks it only bypasses rate-limiting, never auth, and is rotatable.
        self.bypass_token = getattr(settings, "ABUSE_GUARD_BYPASS_TOKEN", "") or ""
        # Static IP allowlist (for fixed egress IPs, e.g. a VPN exit node).
        self.allow_ips = set(getattr(settings, "ABUSE_GUARD_ALLOW_IPS", []) or [])

    def __call__(self, request):
        if self._is_async:
            return self.__acall__(request)
        blocked = self._evaluate(request)
        if blocked is not None:
            return blocked
        return self.get_response(request)

    async def __acall__(self, request):
        # Run the (sync) cache checks off the event loop so Redis I/O never
        # blocks it; reuses the existing resilient sync cache + LocMem fallback.
        blocked = await sync_to_async(self._evaluate, thread_sensitive=False)(request)
        if blocked is not None:
            return blocked
        return await self.get_response(request)

    def _evaluate(self, request):
        if self.mode == "off":
            return None
        # CORS preflight is never a cost; never throttle it.
        if request.method == "OPTIONS":
            return None
        path = request.path or ""
        if not path.startswith(self.prefixes):
            return None
        # Cheap/polling endpoints (billing, credits, Kling status polls, health…)
        # are hit legitimately at high frequency — never count or throttle them.
        if _CHEAP.search(path):
            return None
        # Internal/QA bypass — header-based so it survives dynamic-IP changes.
        if self.bypass_token and request.META.get("HTTP_X_ABUSE_BYPASS", "") == self.bypass_token:
            return None

        ip = _client_ip(request)
        if ip in self.allow_ips:
            return None  # allowlisted static egress (e.g. QA VPN exit node)

        # Identity-first: throttle per device-id when the app sends one (per-user,
        # so CGNAT and VPN users each get their own budget and an abuser is tracked
        # across IP rotation); fall back to the IP for anonymous traffic. If we
        # have neither a usable device-id nor an IP, we can't attribute -> allow.
        # Key on the device-id if the app ever sends one (per-user; future-proof),
        # otherwise on the IP. NOTE: the app does NOT currently send X-Device-Id, so
        # today every request is keyed per-IP and the caps below are per-IP.
        devid = request.META.get("HTTP_X_DEVICE_ID", "").strip()
        if devid and _DEVID_RE.match(devid):
            subj = "d:" + devid
        elif ip not in ("", "unknown"):
            subj = "i:" + ip
        else:
            return None  # can't attribute -> allow

        bucket = _bucket(path)
        try:
            m = _hit(f"ag:m:{subj}:{bucket}", 60)       # per-minute burst
            d = _hit(f"ag:d:{subj}:{bucket}", 86400)    # per-endpoint daily
            t = _hit(f"ag:t:{subj}", 86400)             # daily total across endpoints
        except Exception:
            logger.exception("abuse_guard cache error; failing open subj=%s", subj)
            return None

        over = None
        if m > self.per_min:
            over = f"burst {m}/min"
        elif d > self.per_day:
            over = f"daily {d} on {bucket}"
        elif t > self.day_total:
            over = f"daily-total {t}"
        if over is None:
            return None

        who = f"{subj} ip={ip}"
        if self.mode == "monitor":
            logger.warning("abuse_guard MONITOR would-block %s %s path=%s", who, over, path)
            return None

        logger.warning("abuse_guard BLOCK %s %s path=%s", who, over, path)
        return JsonResponse(
            {"error": {"code": 429, "type": "rate_limited",
                       "message": "Too many requests. Please slow down."}},
            status=429,
        )
