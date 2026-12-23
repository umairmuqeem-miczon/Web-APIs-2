"""
Google Play Integrity verification for VDM00138 "Video Downloader App - Mesh" (Android).

A pure verification service (no views), used by the attest endpoint (vdm00138_attest_views.py).

* Standard Play Integrity request, decoded by Google's `decodeIntegrityToken`. The app attests once per
  session (POST /ai/138/attest) and then carries a short-lived bearer token, so the daily decode quota
  (about 10,000) is only spent on attestations.
* The app binds each token to its handshake with requestHash = SHA256("{install_id}:{nonce}"); we recompute
  and compare it, so a token taken from a genuine device cannot attest another install.
* The package name is fixed on the server and never read from the client.
* Every outbound call is bounded: the Google token refresh (connect 5 s / read 10 s, run OUTSIDE the lock so one
  slow refresh cannot queue every attest behind it) and the decode call (5 s / 10 s).

Enforcement (VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE):
    off      skip verification, ALLOW (local development only)
    monitor  decode and log the real verdict, always ALLOW (measure before blocking anyone)
    enforce  act on the verdict
The service-account file is read through cfg()/service_account_credentials (secrets store first, file path
fallback). The mode, like the floor numbers, resolves admin row -> cfg() store -> settings (see
vdm00138_config.py). The code default is "enforce" (safe if the setting is missing); the env files ship "monitor".

Failing devices (same design as ACD00308 / Genora 326): a device-QUALITY failure is not a 403. The attest endpoint
mints the LIMITED floor (a small per-install daily cap, bounded by a per-IP cap on new failing devices), and
"could not verify" is a retryable status.
"""

import hashlib
import logging
import threading
import time

import requests
from django.conf import settings
from django.core.cache import cache
from google.auth.transport.requests import Request as GoogleAuthRequest

from backend_secrets.conf import cfg, cfg_bool
from backend_secrets.credentials import service_account_credentials

logger = logging.getLogger(__name__)

PROJECT_KEY = "VDM00138"
PLAY_INTEGRITY_SCOPES = ["https://www.googleapis.com/auth/playintegrity"]
_DECODE_URL = "https://playintegrity.googleapis.com/v1/{package}:decodeIntegrityToken"

# (connect, read) seconds. google-auth's own default is 120 s, which would pin a worker.
_TOKEN_REFRESH_TIMEOUT = (5, 10)
_DECODE_TIMEOUT = (5, 10)


class _BoundedGoogleAuthRequest(GoogleAuthRequest):
    """google-auth transport whose default timeout is _TOKEN_REFRESH_TIMEOUT instead of 120 s."""

    def __call__(self, url, method="GET", body=None, headers=None, timeout=_TOKEN_REFRESH_TIMEOUT, **kwargs):
        return super().__call__(url, method=method, body=body, headers=headers, timeout=timeout, **kwargs)


def package_name():
    # Fixed server-side, never accepted from the client. Store-first via cfg() so it can be flipped from TaskZone
    # without a redeploy; falls back to the settings/env value, then "". It must be the app's real applicationId
    # before the mode is 'enforce' (a wrong package makes every real attestation fail the package check).
    return cfg("VDM00138_PACKAGE_NAME", project_key=PROJECT_KEY, default="") or ""


class Tier:
    ALLOW = "allow"      # full access
    LIMITED = "limited"  # failing / weaker device: small per-install daily cap (the "floor")
    BLOCK = "block"      # tampered / proxied / replayed request: rejected


# ─── Block-reason classification + remediation (same rules as ACD00308 / Genora) ─────────────────

# Reasons where the server COULD NOT verify (Google decode error, outage, daily decode budget used up, a stale
# token on a slow link). That is not a verdict about the device: the attest endpoint answers a retryable status
# (default 425), never a 403. Replay is already stopped by the single-use nonce and the requestHash binding, so
# the freshness window is defence in depth; a token with no timestamp at all (missing_timestamp) stays a 403.
UNVERIFIABLE_REASONS = frozenset({"decode_error", "decode_ceiling_reached", "stale_timestamp"})


def is_unverifiable(reason):
    return reason in UNVERIFIABLE_REASONS


# Device-QUALITY failures (uncertified, unlicensed, unrecognised build, basic integrity not allowed). They are not
# hard-blocked: the attest endpoint mints the LIMITED floor. Every other BLOCK (package_mismatch,
# request_hash_mismatch, missing_timestamp, malformed_payload) is a request-AUTHENTICITY failure and stays a 403.
DEVICE_QUALITY_BLOCK_REASONS = frozenset({
    "no_device_integrity",
    "unlicensed",
    "unrecognized_app",
    "basic_integrity_blocked",
})


def is_device_quality_block(reason):
    return reason in DEVICE_QUALITY_BLOCK_REASONS


# Google's own fix-it dialog code, passed by the app to its IntegrityDialog. Only emitted when a dialog can
# help: never for emulators (virtual_integrity), review/debug builds (unrecognized_app) or tampering.
_REMEDIATION_BY_REASON = {
    "unlicensed": "GET_LICENSED",
    "no_device_integrity": "GET_INTEGRITY",
    "basic_integrity": "GET_INTEGRITY",
    "basic_integrity_blocked": "GET_INTEGRITY",
}


def remediation_for(reason):
    return _REMEDIATION_BY_REASON.get(reason or "")


# ─── Config ─────────────────────────────────────────────────────────────────

def enforcement_mode():
    # Admin row (VDM00138PlayIntegrityConfig) -> cfg() store -> settings default ("enforce" if nothing is set).
    from .vdm00138_config import pi_value
    mode = str(pi_value("enforcement_mode", "enforce")).strip().lower()
    return mode if mode in ("off", "monitor", "enforce") else "enforce"     # a typo must not switch protection off (as AMG00495)


def timestamp_tolerance_seconds():
    return int(cfg("VDM00138_PLAY_INTEGRITY_TIMESTAMP_TOLERANCE_SECONDS", project_key=PROJECT_KEY, default=300))


def _fail_open():
    # cfg_bool, not bool(cfg()): the store delivers text, and bool("False") is True.
    return cfg_bool("VDM00138_PLAY_INTEGRITY_FAIL_OPEN", project_key=PROJECT_KEY, default=False)


def _allow_basic():
    return cfg_bool("VDM00138_PLAY_INTEGRITY_ALLOW_BASIC", project_key=PROJECT_KEY, default=True)


def _require_licensed():
    return cfg_bool("VDM00138_PLAY_INTEGRITY_REQUIRE_LICENSED", project_key=PROJECT_KEY, default=True)


def _daily_decode_ceiling():
    # Global bound on Google decode calls per UTC day, kept just under Google's default quota so a spike
    # cannot exhaust it. 0 disables the breaker.
    return int(cfg("VDM00138_PLAY_INTEGRITY_DAILY_DECODE_CEILING", project_key=PROJECT_KEY, default=9500))


def _decode_budget_available():
    """Count one decode against a per-UTC-day ceiling. Fails open if the cache is down: the breaker must
    never be the thing that breaks attestation."""
    ceiling = _daily_decode_ceiling()
    if ceiling <= 0:
        return True
    key = f"vdm00138:decode_budget:{time.strftime('%Y%m%d', time.gmtime())}"
    try:
        if cache.add(key, 1, timeout=90000):
            return True
        return cache.incr(key) <= ceiling
    except Exception:
        logger.exception("vdm00138 decode-budget accounting failed")
        return True


# ─── Service-account access token ───────────────────────────────────────────

_credentials = None
_credentials_lock = threading.Lock()


def _access_token():
    """OAuth2 token for the Play Integrity API. The lock guards only the look-up/swap of the credentials
    object; the network refresh runs outside it."""
    global _credentials
    if _credentials is not None and _credentials.valid:
        return _credentials.token
    with _credentials_lock:
        credentials = service_account_credentials(
            "VDM00138_PLAY_INTEGRITY_CREDENTIALS_PATH", project_key=PROJECT_KEY,
            scopes=PLAY_INTEGRITY_SCOPES,
            fallback_path=getattr(settings, "VDM00138_PLAY_INTEGRITY_CREDENTIALS_PATH", ""),
        ) or _credentials
    if credentials is None:
        raise RuntimeError("VDM00138_PLAY_INTEGRITY_CREDENTIALS_PATH is not configured")
    if not credentials.valid:
        credentials.refresh(_BoundedGoogleAuthRequest())
    with _credentials_lock:
        _credentials = credentials
    return credentials.token


def decode_integrity_token(integrity_token):
    """Exchange the client's opaque token for plain verdicts (`tokenPayloadExternal`). Raises on failure so
    the caller applies the fail-open/closed policy."""
    response = requests.post(
        _DECODE_URL.format(package=package_name()),
        headers={"Authorization": f"Bearer {_access_token()}", "Content-Type": "application/json"},
        json={"integrity_token": integrity_token},
        timeout=_DECODE_TIMEOUT,
    )
    response.raise_for_status()
    body = response.json()
    return body.get("tokenPayloadExternal", body)


# ─── Verdict ────────────────────────────────────────────────────────────────

def expected_request_hash(install_id, nonce):
    return hashlib.sha256(f"{install_id}:{nonce}".encode("utf-8")).hexdigest()


def evaluate_verdict(payload, request_hash):
    """Map a decoded payload to (Tier, reason). Order: request authenticity (package, hash, freshness), then
    app authenticity, licensing, then device integrity."""
    if not isinstance(payload, dict):
        return Tier.BLOCK, "malformed_payload"
    details = payload.get("requestDetails") or {}
    app = payload.get("appIntegrity") or {}
    device = payload.get("deviceIntegrity") or {}
    account = payload.get("accountDetails") or {}

    if details.get("requestPackageName") != package_name():
        return Tier.BLOCK, "package_mismatch"
    if details.get("requestHash") != request_hash:
        return Tier.BLOCK, "request_hash_mismatch"
    try:
        token_ms = int(details.get("timestampMillis"))
    except (TypeError, ValueError):
        return Tier.BLOCK, "missing_timestamp"
    if abs(int(time.time() * 1000) - token_ms) > timestamp_tolerance_seconds() * 1000:
        return Tier.BLOCK, "stale_timestamp"
    if app.get("appRecognitionVerdict") == "UNRECOGNIZED_VERSION":
        return Tier.BLOCK, "unrecognized_app"
    if _require_licensed() and account.get("appLicensingVerdict") == "UNLICENSED":
        return Tier.BLOCK, "unlicensed"
    verdicts = set(device.get("deviceRecognitionVerdict") or [])
    if verdicts & {"MEETS_STRONG_INTEGRITY", "MEETS_DEVICE_INTEGRITY"}:
        return Tier.ALLOW, "device_integrity"
    if "MEETS_BASIC_INTEGRITY" in verdicts:
        return (Tier.LIMITED, "basic_integrity") if _allow_basic() else (Tier.BLOCK, "basic_integrity_blocked")
    # MEETS_VIRTUAL_INTEGRITY: a virtual device Google itself vouches for (its own emulators, Play Games on PC);
    # Google's reviewers and pre-launch farm run on these, so it gets the LIMITED floor (same toggle), not a block.
    if "MEETS_VIRTUAL_INTEGRITY" in verdicts:
        return (Tier.LIMITED, "virtual_integrity") if _allow_basic() else (Tier.BLOCK, "basic_integrity_blocked")
    return Tier.BLOCK, "no_device_integrity"


def verify_integrity(integrity_token, install_id, nonce):
    """Decode and evaluate a token. Returns (tier, detail); detail["reason"] says why. off/monitor never BLOCK;
    enforce acts on the verdict. A Google failure follows VDM00138_PLAY_INTEGRITY_FAIL_OPEN (default closed)."""
    mode = enforcement_mode()
    if mode == "off":
        return Tier.ALLOW, {"reason": "enforcement_off"}

    if not integrity_token or not isinstance(integrity_token, str):
        if mode == "monitor":
            logger.warning("vdm00138 play-integrity monitor: missing token")
            return Tier.ALLOW, {"reason": "missing_token", "would_block": True}
        return Tier.BLOCK, {"reason": "missing_token"}

    if not _decode_budget_available():
        logger.critical("vdm00138 play-integrity: daily decode ceiling reached mode=%s", mode)
        if mode == "monitor":
            return Tier.ALLOW, {"reason": "decode_ceiling_reached", "would_block": True}
        if _fail_open():
            return Tier.ALLOW, {"reason": "decode_ceiling_reached_fail_open"}
        return Tier.BLOCK, {"reason": "decode_ceiling_reached"}

    try:
        payload = decode_integrity_token(integrity_token)
    except Exception:
        logger.exception("vdm00138 play-integrity decode failed")
        if _fail_open():
            return Tier.ALLOW, {"reason": "decode_error_fail_open"}
        if mode == "monitor":
            return Tier.ALLOW, {"reason": "decode_error", "would_block": True}
        return Tier.BLOCK, {"reason": "decode_error"}

    tier, reason = evaluate_verdict(payload, expected_request_hash(install_id, nonce or ""))
    if mode == "monitor":
        logger.info("vdm00138 play-integrity monitor: tier=%s reason=%s", tier, reason)
        return Tier.ALLOW, {"reason": reason, "would_tier": tier}
    if tier == Tier.BLOCK:
        logger.info("vdm00138 play-integrity enforce: BLOCK reason=%s", reason)
    return tier, {"reason": reason}
