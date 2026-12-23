"""Shared building blocks of every AI proxy endpoint: error envelope, upstream relays, moderation and the HMAC base view."""

import asyncio
import base64
import io
import json
import logging
import threading

from django.conf import settings
from django.http import HttpResponse, StreamingHttpResponse
from rest_framework.views import APIView

from core.utils import HMACAuthMixin
from generic_apis.content_moderation import extract_messages_text, moderate_multimodal
from generic_apis.openai_error_shield import shield_sse_chunk, shield_upstream

logger = logging.getLogger(__name__)

OPENAI_RESPONSES_URL = "https://api.openai.com/v1/responses"
OPENAI_CHAT_COMPLETIONS_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_TRANSCRIPTION_URL = "https://api.openai.com/v1/audio/transcriptions"
GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/models"
GEMINI_V1_BASE_URL = "https://generativelanguage.googleapis.com/v1/models"
TEXT_TIMEOUT = (5, 60)
IMAGE_TIMEOUT = (5, 115)
AUDIO_TIMEOUT = (5, 120)


def backend_error(code, error_type, message, status_code):
    return HttpResponse(
        json.dumps(
            {
                "error": {
                    "code": code,
                    "type": error_type,
                    "message": message,
                }
            }
        ),
        status=status_code,
        content_type="application/json",
    )


def timeout_response():
    return backend_error(504, "timeout", "AI provider request timed out.", 504)


def service_unavailable_response():
    return backend_error(503, "service_unavailable", "AI provider service unavailable.", 503)


def server_error_response():
    return backend_error(500, "server_error", "Server error.", 500)


def upstream_json_response(upstream_response):
    try:
        # OpenAI's "no access to model" error is masked (project id / pinned-model
        # leak); every other upstream response is relayed verbatim.
        shielded = shield_upstream(
            upstream_response.status_code,
            upstream_response.content,
            where=str(getattr(upstream_response, "url", "")),
        )
        if shielded is not None:
            return HttpResponse(shielded[1], status=shielded[0], content_type="application/json")
        return HttpResponse(
            upstream_response.content,
            status=upstream_response.status_code,
            content_type=upstream_response.headers.get("Content-Type", "application/json"),
        )
    finally:
        upstream_response.close()


INPUT_IMAGE_MAX_DIMENSION = 1024  # "1K" — matches the AI Home Design output cap


def compress_request_images(body_bytes, max_dimension=INPUT_IMAGE_MAX_DIMENSION):
    """
    For "verbatim passthrough" Gemini proxy views (IACM00337, AFA00351, ...):
    downscale any inline_data image the CLIENT is sending us whose longest
    edge exceeds max_dimension, re-encoding it as JPEG quality 85 — same
    algorithm as AI Home Design's own output-side resize, applied here to
    the input side instead. Scope is deliberately narrow: this only ever
    touches contents[].parts[].inline_data.data; nothing else in the body
    (generationConfig included) is read or modified, and Gemini's response
    is still relayed completely unchanged by the caller.

    Takes and returns raw request-body bytes so callers can drop this in
    ahead of an existing `data=request.body` forward with no other changes.
    Never raises: any parse or image-decode failure just means the original
    bytes are forwarded as-is, so a malformed body still reaches Gemini and
    gets Gemini's own real validation error rather than a proxy-side 500.
    """
    try:
        body = json.loads(body_bytes or b"{}")
    except (ValueError, TypeError):
        return body_bytes

    contents = body.get("contents") if isinstance(body, dict) else None
    if not isinstance(contents, list):
        return body_bytes

    from PIL import Image

    changed = False
    for item in contents:
        parts = item.get("parts") if isinstance(item, dict) else None
        if not isinstance(parts, list):
            continue
        for part in parts:
            inline = part.get("inline_data") if isinstance(part, dict) else None
            data = inline.get("data") if isinstance(inline, dict) else None
            if not isinstance(data, str) or not data:
                continue
            try:
                raw = base64.b64decode(data)
                with Image.open(io.BytesIO(raw)) as im:
                    if max(im.size) <= max_dimension:
                        continue  # already within 1K, leave untouched
                    im.thumbnail((max_dimension, max_dimension))
                    if im.mode not in ("RGB", "L"):
                        im = im.convert("RGB")
                    buf = io.BytesIO()
                    im.save(buf, format="JPEG", quality=85)
                inline["data"] = base64.b64encode(buf.getvalue()).decode("ascii")
                inline["mime_type"] = "image/jpeg"
                changed = True
            except Exception:
                logger.exception("Input image compression failed; forwarding original bytes for this part")

    if not changed:
        return body_bytes
    return json.dumps(body).encode("utf-8")


def sse_response(upstream_response):
    """Stream upstream Server-Sent Events (SSE) to the client in real time — each
    frame is relayed the instant it arrives from Gemini/OpenAI, matching the
    latency of hitting the provider directly.

    Why an *async* generator (not the obvious ``for chunk in iter_content`` loop):
    this app runs under **ASGI** (``core.asgi:application`` under uvicorn). When
    Django 5.x serves a StreamingHttpResponse backed by a *synchronous* iterator
    over ASGI, ``StreamingHttpResponse.__aiter__`` falls back to
    ``await sync_to_async(list)(self.streaming_content)`` — which drains the WHOLE
    upstream reply before yielding a single byte, so the client sees nothing until
    generation finishes and then gets everything in one burst. Handing the ASGI
    handler an *async* iterator makes it ``async for`` over the parts and flush
    each as it is yielded. (Mirrors the hardened helper in
    Web-APIs ``generic_apis/ai_plant_identifier.py``.)

    The upstream ``requests`` stream is synchronous, so a daemon pump thread does
    the blocking ``iter_content`` reads off the event loop and hands each chunk to
    the loop via ``call_soon_threadsafe``; the async generator yields them as they
    arrive. ``shield_sse_chunk`` is applied per read exactly as before — the read
    granularity (``chunk_size=None``) is unchanged, so masking behaves identically.
    No manual ``Transfer-Encoding`` header: under ASGI the server owns transfer
    framing, and setting it by hand makes uvicorn/nginx buffer to reconcile it.
    """

    _DONE = object()
    where = str(getattr(upstream_response, "url", ""))

    async def stream_events():
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()

        def pump():
            # Runs off the event loop: the blocking socket reads happen here so
            # they can never stall the ASGI worker's loop.
            try:
                for chunk in upstream_response.iter_content(chunk_size=None):
                    if chunk:
                        loop.call_soon_threadsafe(queue.put_nowait, chunk)
            except Exception:  # noqa: BLE001 — upstream/socket errors (incl. the
                # deliberate close() below on client disconnect) just end the stream.
                pass
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, _DONE)
                upstream_response.close()

        thread = threading.Thread(target=pump, name="sse-pump", daemon=True)
        thread.start()

        try:
            while True:
                chunk = await queue.get()
                if chunk is _DONE:
                    return
                yield shield_sse_chunk(chunk, where=where)
        finally:
            # Client disconnected (or we're done): closing the upstream unblocks
            # the pump thread's read so it can exit instead of leaking.
            upstream_response.close()

    response = StreamingHttpResponse(
        stream_events(),
        status=upstream_response.status_code,
        content_type="text/event-stream",
    )
    response["Cache-Control"] = "no-cache"
    response["X-Accel-Buffering"] = "no"
    return response


def gemini_error_response(upstream_response, *, remap_forbidden_to_unavailable=False):
    # A 403 from Gemini is an upstream key/billing/spend-cap (PERMISSION_DENIED)
    # failure on OUR side, never a client/device problem. Callers that opt in
    # remap it to a retryable 503: on Play-Integrity routes a relayed
    # 403 collides with the Play-Integrity "integrity_failed" / "Access revoked"
    # 403s, so the Android app shows a wrong "device not certified" dialog for
    # what is really a billing outage. Remapping keeps 403 a pure Play-Integrity
    # signal. Same convention the attest path already follows (a provider outage
    # is a retryable 503, not a 403 — see docs/claude/self-review.md item 5).
    # Off by default: every other Gemini proxy relays Gemini's status verbatim.
    if remap_forbidden_to_unavailable and upstream_response.status_code == 403:
        return service_unavailable_response()

    message = "Gemini request failed."
    try:
        error_body = upstream_response.json()
        message = (
            error_body.get("error", {}).get("message")
            or error_body.get("message")
            or message
        )
    except ValueError:
        if upstream_response.text:
            message = upstream_response.text

    error_type = "server_error"
    if upstream_response.status_code == 400:
        error_type = "invalid_request"
    elif upstream_response.status_code == 401:
        error_type = "unauthorized"
    elif upstream_response.status_code == 429:
        error_type = "rate_limit_exceeded"
    elif upstream_response.status_code == 503:
        error_type = "service_unavailable"
    elif upstream_response.status_code == 504:
        error_type = "timeout"

    return backend_error(
        upstream_response.status_code,
        error_type,
        message,
        upstream_response.status_code,
    )


class SecuredProxyAPIView(HMACAuthMixin, APIView):
    """
    Base view for AI proxy endpoints.
    Security is fully handled by the shared core.utils.HMACAuthMixin.
    """

    nonce_cache_prefix = "api_nonce"

    def get_hmac_credentials(self):
        return settings.API_HMAC_KEY_ID, settings.API_HMAC_SECRET


def _is_stream_request(request):
    """Returns True if the request body contains `"stream": true`."""
    try:
        body = json.loads(request.body or b"{}")
        return bool(body.get("stream"))
    except (ValueError, AttributeError):
        return False


def content_blocked_response(categories):
    return backend_error(
        400,
        "content_policy_violation",
        "Content blocked: input violates content policy. Categories: "
        + ", ".join(categories),
        400,
    )


def _moderate_openai_body(request):
    """Parse an OpenAI-style request body and moderate its text/image inputs.

    Returns a blocking HttpResponse if flagged, else None. Never raises on
    malformed JSON — the upstream call will report the error itself.
    """
    try:
        body = json.loads(request.body or b"{}")
    except (ValueError, AttributeError):
        return None
    if not isinstance(body, dict):
        return None

    texts = []
    images = []

    inst = body.get("instructions")
    if isinstance(inst, str):
        texts.append(inst)

    inp = body.get("input")
    if isinstance(inp, str):
        texts.append(inp)
    elif isinstance(inp, list):
        texts.extend(extract_messages_text(inp))

    msgs = body.get("messages")
    if isinstance(msgs, list):
        texts.extend(extract_messages_text(msgs))
        for m in msgs:
            content = m.get("content") if isinstance(m, dict) else None
            if isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "image_url":
                        url = (part.get("image_url") or {}).get("url")
                        if isinstance(url, str):
                            images.append(url)

    flagged = moderate_multimodal(text_parts=texts, image_urls=images)
    if flagged:
        return content_blocked_response(flagged)
    return None
