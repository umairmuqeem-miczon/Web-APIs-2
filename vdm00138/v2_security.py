"""
Session and request-signature primitives shared by every attested project.

A project's attest view verifies the device (Play Integrity / App Attest) and calls create_session(); the app then
sends the session token as a bearer and signs every request with the per-session key. Sessions and installs can be
revoked instantly. All state lives in django.core.cache (Redis in production, see core/cache.py).
"""

import hashlib
import hmac
import json
import logging
import re
import secrets
import time

from django.conf import settings
from django.core.cache import cache

logger = logging.getLogger(__name__)


def _cfg(name, default):
    return getattr(settings, name, default)


def session_ttl():
    return int(_cfg("GENORA_V2_SESSION_TTL_SECONDS", 3600))


def sig_tolerance():
    return int(_cfg("GENORA_V2_SIG_TOLERANCE_SECONDS", 300))


_SESSION_PREFIX = "v2:session"
_SIG_NONCE_PREFIX = "v2:signonce"
_REVOKED_TOKEN_PREFIX = "v2:revoked:token"
_REVOKED_INSTALL_PREFIX = "v2:revoked:install"

# install_id shape accepted from the client: bounded so it can't be abused as a cache-key injection vector.
_INSTALL_ID_PATTERN = re.compile(r"^[A-Za-z0-9_\-]{8,128}$")

# Signature nonce shape (UUID-friendly, same as the HMAC nonce contract).
_SIG_NONCE_PATTERN = re.compile(r"^[A-Za-z0-9\-]{8,64}$")


def _valid_install_id(install_id) -> bool:
    return isinstance(install_id, str) and bool(_INSTALL_ID_PATTERN.fullmatch(install_id))


def create_session(install_id: str, integrity_tier: str = "standard", ttl: int = None) -> dict:
    """Mint a session bound to the client's install_id.

    Returns the credential set delivered to the client exactly once:
        session_token  — opaque bearer string; also the cache lookup key.
        session_key    — per-session HMAC key for signing requests.
        install_id     — echoed back (the opaque quota bucket).
        expires_in     — session TTL in seconds.

    `integrity_tier` records the Play Integrity outcome ("allow"/"limited", or the
    default "standard") so the quota layer can apply
    a reduced cap to lower-trust devices. Stored server-side only.

    The session record (install_id + session_key) is stored server-side only,
    with a TTL equal to the token lifetime. Validity == presence in the cache,
    so revocation is a single key delete.
    """
    session_token = secrets.token_urlsafe(32)
    session_key = secrets.token_hex(32)
    ttl = int(ttl) if ttl else session_ttl()

    cache.set(
        f"{_SESSION_PREFIX}:{session_token}",
        json.dumps({
            "install_id": install_id,
            "session_key": session_key,
            "integrity_tier": integrity_tier,
            "created_at": int(time.time()),
        }),
        timeout=ttl,
    )

    return {
        "session_token": session_token,
        "session_key": session_key,
        "install_id": install_id,
        "expires_in": ttl,
    }


def get_session(session_token: str):
    """Return the session record dict for a token, or None if absent/expired."""
    if not session_token or not isinstance(session_token, str) or len(session_token) > 256:
        return None
    raw = cache.get(f"{_SESSION_PREFIX}:{session_token}")
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def revoke_token(session_token: str) -> None:
    """Immediately invalidate a single session token."""
    if session_token:
        cache.delete(f"{_SESSION_PREFIX}:{session_token}")
        # Also blocklist for the remaining tolerance window in case the record
        # is served from a degraded per-worker fallback cache.
        cache.set(f"{_REVOKED_TOKEN_PREFIX}:{session_token}", 1, timeout=session_ttl())


def revoke_install(install_id: str, timeout_seconds: int = 30 * 24 * 3600) -> None:
    """Blocklist an install_id. Every v2 request bound to it is rejected until
    the block expires (default 30 days). Cuts off an abusive device without a
    redeploy."""
    if install_id:
        cache.set(f"{_REVOKED_INSTALL_PREFIX}:{install_id}", 1, timeout=timeout_seconds)


def is_revoked(session_token: str, install_id: str) -> bool:
    if session_token and cache.get(f"{_REVOKED_TOKEN_PREFIX}:{session_token}"):
        return True
    if install_id and cache.get(f"{_REVOKED_INSTALL_PREFIX}:{install_id}"):
        return True
    return False


def _body_hash(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def _request_path(request) -> str:
    """The path used in the signing string. Uses the raw path so the client and
    server agree byte-for-byte (includes the <model> segment for vision routes)."""
    return request.path


def verify_request_signature(request, session_key: str, bind_query: bool = False) -> bool:
    """Validate the per-request HMAC signature.

    Signing string (client side):
        "{METHOD}\\n{path}\\n{timestamp}\\n{nonce}\\n{sha256_hex(raw_body)}"

    With bind_query=True (opt-in, for GET routes whose parameters live in the
    query string — e.g. FS00423) the raw query string is signed too, as an extra
    line right after the path:
        "{METHOD}\\n{path}\\n{raw_query_string}\\n{timestamp}\\n{nonce}\\n{sha256_hex(raw_body)}"
    where raw_query_string is request.META["QUERY_STRING"] (no leading "?"; empty
    when there is none). Every other caller keeps the default (False) format.

    Signature:
        HMAC_SHA256(session_key, signing_string).hexdigest()

    Enforces a timestamp window and single-use nonce (replay protection) using
    the same cache-based approach as the v1 HMAC layer.
    """
    if not session_key:
        return False

    timestamp_str = request.headers.get("X-Sig-Timestamp", "")
    nonce = request.headers.get("X-Sig-Nonce", "")
    received_sig = request.headers.get("X-Signature", "")

    if not timestamp_str or not nonce or not received_sig:
        return False

    try:
        timestamp = int(timestamp_str)
    except (ValueError, TypeError):
        return False

    if abs(int(time.time()) - timestamp) > sig_tolerance():
        return False

    if not _SIG_NONCE_PATTERN.match(nonce):
        return False

    # Replay protection: nonce is single-use within the tolerance window.
    # cache.add is atomic — returns False if the nonce was already seen.
    nonce_key = f"{_SIG_NONCE_PREFIX}:{nonce}"
    if not cache.add(nonce_key, 1, timeout=sig_tolerance() * 2):
        return False

    parts = [request.method.upper(), _request_path(request)]
    if bind_query:
        parts.append(request.META.get("QUERY_STRING", ""))
    parts += [timestamp_str, nonce, _body_hash(request.body)]
    signing_string = "\n".join(parts)
    expected_sig = hmac.new(
        session_key.encode("utf-8"),
        signing_string.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    # As bytes: compare_digest raises TypeError on a non-ASCII str, which a hostile header can contain.
    return hmac.compare_digest(expected_sig.encode(), received_sig.encode("utf-8", "replace"))
