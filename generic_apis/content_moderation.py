"""
Content moderation guard.

Single entry point used by every OpenAI / Gemini view (and websocket consumer)
in this project to block requests whose user-supplied input violates content
policy: hate (including religious hatred), harassment, sexual, sexual/minors,
self-harm, violence, illicit.

Uses OpenAI's `omni-moderation-latest` endpoint — free, supports text + images,
covers the categories above. Failure of the moderation call itself is
fail-open (the upstream call proceeds) so a temporary moderation outage does
not take the API down.
"""

import json
import logging
from typing import Iterable, List, Optional

import requests
from django.conf import settings
from rest_framework import status
from rest_framework.response import Response

logger = logging.getLogger(__name__)

MODERATION_URL = "https://api.openai.com/v1/moderations"
MODERATION_MODEL = "omni-moderation-latest"
MODERATION_TIMEOUT = 8

BLOCKED_CATEGORIES = {
    "hate",
    "hate/threatening",
    "harassment",
    "harassment/threatening",
    "sexual",
    "sexual/minors",
    "self-harm",
    "self-harm/intent",
    "self-harm/instructions",
    "violence",
    "violence/graphic",
    "illicit",
    "illicit/violent",
}


def _api_key() -> Optional[str]:
    return getattr(settings, "OPENAI_API_KEY", None)


def _call_moderation(payload_input) -> Optional[List[str]]:
    """Return list of flagged category names, [] if clean, None on API failure."""
    api_key = _api_key()
    if not api_key:
        return None
    try:
        resp = requests.post(
            MODERATION_URL,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            data=json.dumps({"model": MODERATION_MODEL, "input": payload_input}),
            timeout=MODERATION_TIMEOUT,
        )
        if resp.status_code != 200:
            logger.warning("Moderation API non-200: %s %s", resp.status_code, resp.text[:200])
            return None
        results = resp.json().get("results", [])
        flagged: List[str] = []
        for r in results:
            if not r.get("flagged"):
                continue
            categories = r.get("categories", {}) or {}
            for name, hit in categories.items():
                if hit and name in BLOCKED_CATEGORIES and name not in flagged:
                    flagged.append(name)
        return flagged
    except requests.exceptions.RequestException as e:
        logger.warning("Moderation API request failed: %s", e)
        return None


def moderate_text(text: Optional[str]) -> List[str]:
    """Scan a single text blob. Returns list of flagged categories (empty if clean)."""
    if not text or not isinstance(text, str) or not text.strip():
        return []
    flagged = _call_moderation(text)
    return flagged or []


def moderate_multimodal(
    text_parts: Optional[Iterable[str]] = None,
    image_urls: Optional[Iterable[str]] = None,
) -> List[str]:
    """
    Scan a mix of text segments and image URLs (data: URIs are accepted).
    Returns the union of flagged categories.
    """
    items = []
    if text_parts:
        for t in text_parts:
            if isinstance(t, str) and t.strip():
                items.append({"type": "text", "text": t})
    if image_urls:
        for url in image_urls:
            if isinstance(url, str) and url.strip():
                items.append({"type": "image_url", "image_url": {"url": url}})
    if not items:
        return []
    flagged = _call_moderation(items)
    return flagged or []


def extract_messages_text(messages) -> List[str]:
    """
    Pull plain text out of an OpenAI/Gemini-style messages list.
    Accepts list[{"role","content"}] where content is str or list of parts.
    """
    out: List[str] = []
    if not isinstance(messages, list):
        return out
    for m in messages:
        if not isinstance(m, dict):
            continue
        # OpenAI: ignore assistant outputs — we only moderate user/system inputs
        role = m.get("role")
        if role == "assistant":
            continue
        content = m.get("content")
        if isinstance(content, str):
            out.append(content)
        elif isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    continue
                if part.get("type") in ("text", "input_text") and isinstance(part.get("text"), str):
                    out.append(part["text"])
    return out


def blocked_response(flagged: List[str]) -> Response:
    """Standard 400 response for blocked content."""
    return Response(
        {
            "error": {
                "message": "Content blocked: input violates content policy",
                "type": "content_policy_violation",
                "categories": flagged,
            }
        },
        status=status.HTTP_400_BAD_REQUEST,
    )


def guard_text(text: Optional[str]) -> Optional[Response]:
    """Convenience: returns a 400 Response if text is flagged, else None."""
    flagged = moderate_text(text)
    if flagged:
        return blocked_response(flagged)
    return None


def guard_multimodal(
    text_parts: Optional[Iterable[str]] = None,
    image_urls: Optional[Iterable[str]] = None,
) -> Optional[Response]:
    flagged = moderate_multimodal(text_parts=text_parts, image_urls=image_urls)
    if flagged:
        return blocked_response(flagged)
    return None
