"""The canonical string that the client signs and the server verifies.

Both sides MUST build this byte-for-byte identically, so the format is rigid and versioned by the project's signing
scheme prefix (`Project.scheme`, e.g. "RDM1"):

    <scheme>\\n
    <HTTP-METHOD, uppercase>\\n
    <path, exactly as requested, e.g. /api/rdm/status>\\n
    <raw query string, '' if none>\\n
    <device id>\\n
    <unix timestamp, seconds, as sent in X-Timestamp>\\n
    <nonce, exactly as sent in X-Nonce>\\n
    <lowercase hex SHA-256 of the raw request body>

The signature is ECDSA over SHA-256 of these UTF-8 bytes ("SHA256withECDSA"), DER-encoded, then Base64 in the X-Signature
header.

The scheme differs for every project (and from Football Reels' "AVD1") on purpose: a signature made for another app can
never verify here, even if a key were shared.
"""
import hashlib


def body_sha256_hex(body):
    return hashlib.sha256(body or b"").hexdigest()


def build_signing_message(*, scheme, method, path, query_string, device_id, timestamp, nonce, body):
    parts = [
        scheme,
        (method or "").upper(),
        path or "",
        query_string or "",
        device_id or "",
        str(timestamp),
        nonce or "",
        body_sha256_hex(body),
    ]
    return "\n".join(parts).encode("utf-8")
