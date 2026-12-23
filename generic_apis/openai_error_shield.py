"""
Mask OpenAI's "no access to model" error before it reaches an API client.

Our OpenAI endpoints pin the model server-side. When the pinned model isn't
allowed by the key's OpenAI project (dashboard model allowlist), OpenAI answers

    403 {"error": {"message": "Project `proj_...` does not have access to model
         `gpt-5.1`", "code": "model_not_found", ...}}

and relaying that verbatim leaks the OpenAI project id, the model id and the fact
that models are pinned/restricted — recon for anyone who breaches an endpoint.

This module replaces ONLY that error with a neutral 503 carrying an opaque,
fixed reference (MODEL_ACCESS_MASK_REF) that means nothing to an outsider but lets
us recognise the cause (`grep R-4127` in the logs, where the full original error
is recorded). Every other OpenAI error — quota, rate limit, invalid key,
validation, content policy — is deliberately NOT touched: they are useful
indicators for us and existing pass-through contracts depend on them.

It imports nothing from genora_proxy, so both apps can use it without a cycle.
"""

import json
import logging
import re

logger = logging.getLogger(__name__)

MODEL_ACCESS_MASK_REF = "R-4127"
MASKED_STATUS = 503

# "Project `proj_x` does not have access to model `y`" (and close variants).
_ACCESS_MESSAGE = re.compile(r"(?:do(?:es)? not|don't) have access to (?:the )?model", re.IGNORECASE)


def _to_obj(payload):
    """Parse bytes/str JSON to an object; pass dict/list through; else None."""
    if isinstance(payload, (bytes, bytearray)):
        try:
            payload = payload.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(payload, str):
        try:
            return json.loads(payload)
        except ValueError:
            return None
    return payload


def is_model_access_error(status, payload):
    """True only for OpenAI's model-access error.

    `status` is the upstream HTTP status (must be >= 400); pass None to skip the
    status check (used for an error event embedded in an SSE stream / websocket
    frame, where the transport status is 200). Never raises.
    """
    try:
        if status is not None and not (isinstance(status, int) and status >= 400):
            return False
        obj = _to_obj(payload)
        if not isinstance(obj, dict):
            return False
        error = obj.get("error")
        if not isinstance(error, dict):
            return False
        if error.get("code") == "model_not_found":
            return True
        message = error.get("message")
        return isinstance(message, str) and bool(_ACCESS_MESSAGE.search(message))
    except Exception:
        return False


def masked_error_dict():
    return {
        "error": {
            "code": MASKED_STATUS,
            "type": "service_unavailable",
            "message": "Service temporarily unavailable.",
            "reference": MODEL_ACCESS_MASK_REF,
        }
    }


def masked_error_bytes():
    return json.dumps(masked_error_dict()).encode("utf-8")


def _log_hidden(where, status, original):
    try:
        text = original if isinstance(original, str) else json.dumps(original, default=str)
    except Exception:
        text = repr(original)
    logger.error(
        "OpenAI model-access error hidden from client [%s] where=%s status=%s: %s",
        MODEL_ACCESS_MASK_REF, where, status, text[:600],
    )


def shield_upstream(status, content, where=""):
    """For raw-relay helpers. Returns (status, body_bytes) to send instead of the
    upstream response when it is the model-access error, else None."""
    if not is_model_access_error(status, content):
        return None
    _log_hidden(where, status, content.decode("utf-8", "replace") if isinstance(content, (bytes, bytearray)) else content)
    return MASKED_STATUS, masked_error_bytes()


def shield_error_dict(status, data, where=""):
    """For `Response(response.json(), status)` sites. Returns (status, dict) to send
    instead when `data` is the model-access error, else None."""
    if not is_model_access_error(status, data):
        return None
    _log_hidden(where, status, data)
    return MASKED_STATUS, masked_error_dict()


_SSE_MARKERS = (b"model_not_found", b"have access to")


def shield_sse_chunk(chunk, where=""):
    """Mask a mid-stream `data: {"error": ...}` event carrying the model-access
    error. Cheap byte pre-check first; everything else passes through untouched."""
    if not isinstance(chunk, (bytes, bytearray)) or not any(m in chunk for m in _SSE_MARKERS):
        return chunk
    out = []
    changed = False
    for line in chunk.split(b"\n"):
        stripped = line.strip()
        if stripped.startswith(b"data:"):
            body = stripped[5:].strip()
            if is_model_access_error(None, body):
                _log_hidden(where, "sse", body.decode("utf-8", "replace"))
                line = b"data: " + masked_error_bytes()
                changed = True
        out.append(line)
    return b"\n".join(out) if changed else chunk
