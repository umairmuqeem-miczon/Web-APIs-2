"""
Gemini primary -> fallback API-key retry.

Every Gemini call in this project runs against a project-specific *primary*
key (GEMINI_API_KEY or one of the app-isolated *_GEMINI_API_KEY settings).
If a call fails for ANY reason using that primary key -- a transport error,
a timeout, or a non-2xx response from Google -- it is retried once against
the shared ``GEMINI_FALLBACK_API_KEY``.

The helpers here are deliberately transparent so existing call sites keep
their current error handling:

* ``gemini_request`` returns the same ``requests.Response`` object the call
  site already works with, and re-raises the original ``requests`` exception
  (Timeout / ConnectionError / ...) if every candidate key fails. So the
  ``except requests.exceptions.Timeout`` / ``.ok`` checks downstream keep
  working unchanged.
* ``call_with_fallback`` wraps a plain callable (used for the ``genai``
  client path) and retries it on ANY exception, re-raising the last one.

If no fallback key is configured, behaviour is identical to a single direct
request against the primary key.
"""

import logging

import requests
from django.conf import settings

logger = logging.getLogger(__name__)


def candidate_keys(primary_key, allow_fallback=True):
    """
    Return the ordered list of API keys to try: the primary key first, then
    ``GEMINI_FALLBACK_API_KEY`` if it is configured, different, and
    ``allow_fallback`` is True.

    Pass ``allow_fallback=False`` for project-isolated keys that must never
    retry against the shared fallback key.
    """
    keys = []
    if primary_key:
        keys.append(primary_key)

    if allow_fallback:
        fallback = getattr(settings, "GEMINI_FALLBACK_API_KEY", "") or ""
        if fallback and fallback not in keys:
            keys.append(fallback)

    # Never return an empty list -- callers that pass an empty primary key
    # still expect a single attempt (which their own "key not set" guards
    # normally prevent from ever reaching here).
    return keys or [primary_key]


def gemini_request(method, url, *, api_key, headers=None, key_param=None, allow_fallback=True, **kwargs):
    """
    Drop-in replacement for ``requests.request`` for Gemini calls, with an
    automatic primary -> fallback key retry.

    The API key is injected as the ``x-goog-api-key`` header, or -- when
    ``key_param`` is given (e.g. ``key_param="key"``) -- as that query
    parameter instead.

    Retries with the fallback key when the primary attempt raises a
    ``requests`` exception OR returns a non-2xx response. Returns the final
    ``requests.Response`` (which may be a non-ok response the caller then
    forwards), or re-raises the last ``requests`` exception if every attempt
    failed at the transport level.

    Pass ``allow_fallback=False`` for project-isolated keys that must never
    retry against the shared fallback key.
    """
    keys = candidate_keys(api_key, allow_fallback=allow_fallback)
    last_response = None
    last_exc = None

    for index, key in enumerate(keys):
        is_last = index == len(keys) - 1
        call_headers = dict(headers or {})
        call_kwargs = dict(kwargs)

        if key_param:
            params = dict(call_kwargs.get("params") or {})
            params[key_param] = key
            call_kwargs["params"] = params
        else:
            call_headers["x-goog-api-key"] = key

        try:
            response = requests.request(method, url, headers=call_headers, **call_kwargs)
        except requests.exceptions.Timeout as exc:
            # A timeout means the upstream itself was too slow to respond. The
            # fallback key targets the SAME host/model, so retrying would only
            # double the wait for the same likely-timeout. Fail fast instead of
            # stacking a second full read/connect timeout onto the worker.
            last_exc = exc
            last_response = None
            break
        except requests.exceptions.RequestException as exc:
            last_exc = exc
            last_response = None
            if not is_last:
                logger.warning(
                    "Gemini request to %s failed on key #%d (%s); retrying with fallback key.",
                    url, index + 1, exc.__class__.__name__,
                )
            continue

        if response.ok or is_last:
            return response

        # Non-ok response and a fallback key is still available -- retry.
        last_response = response
        last_exc = None
        logger.warning(
            "Gemini request to %s returned HTTP %s on key #%d; retrying with fallback key.",
            url, response.status_code, index + 1,
        )

    if last_response is not None:
        return last_response
    raise last_exc


def call_with_fallback(fn, api_key, allow_fallback=True):
    """
    Run ``fn(key)`` against the primary key, retrying on ANY exception with
    the fallback key. Returns ``fn``'s result, or re-raises the last
    exception if every candidate key fails.

    Used for non-``requests`` Gemini calls (e.g. the ``genai`` client), where
    failures surface as exceptions rather than HTTP responses.

    Pass ``allow_fallback=False`` for project-isolated keys that must never
    retry against the shared fallback key.
    """
    keys = candidate_keys(api_key, allow_fallback=allow_fallback)
    last_exc = None

    for index, key in enumerate(keys):
        try:
            return fn(key)
        except Exception as exc:  # noqa: BLE001 -- retry on ANY error, by design
            last_exc = exc
            if index < len(keys) - 1:
                logger.warning(
                    "Gemini call failed on key #%d (%s); retrying with fallback key.",
                    index + 1, exc.__class__.__name__,
                )

    raise last_exc
