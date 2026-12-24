"""
Shared request normalisation for the endpoints that force gpt-6-luna on OpenAI Chat Completions.

OpenAI shuts down gpt-3.5-turbo (2026-10-23) and gpt-5-nano (2026-12-11). gpt-6-luna is the replacement. Live checks
against the API (2026-10-19/21) found it differs from those models in a few request fields:

  * `max_tokens` is rejected  -> send `max_completion_tokens` instead.
  * `reasoning_effort` accepts none | low | medium | high, but NOT `minimal` (gpt-5-nano's lowest setting).
  * temperature, top_p, stop, logit_bias and presence/frequency_penalty are not worth forwarding: some are rejected
    outright and the rest only work with reasoning off, so they are dropped.

Reasoning tokens count against the completion cap, so reasoning is switched off ("none") unless the client explicitly
asks for one of the supported levels.
"""

import json

GPT6_LUNA_MODEL = "gpt-6-luna"
GPT6_UNSUPPORTED_PARAMS = ("temperature", "top_p", "stop", "logit_bias", "presence_penalty", "frequency_penalty")
GPT6_REASONING_EFFORTS = ("none", "low", "medium", "high")


def normalize_gpt6_luna_body(body, model=GPT6_LUNA_MODEL, keep_client_reasoning=True):
    """Return a copy of the chat-completions request dict adapted to gpt-6-luna.

    keep_client_reasoning=False always forces reasoning off (used for apps that predate gpt-6 and never ask for it).
    """
    body = dict(body)
    body["model"] = model
    if not keep_client_reasoning or body.get("reasoning_effort") not in GPT6_REASONING_EFFORTS:
        body["reasoning_effort"] = "none"  # also turns gpt-5-nano's "minimal" into "none"
    for name in GPT6_UNSUPPORTED_PARAMS:
        body.pop(name, None)
    if "max_tokens" in body:
        max_tokens = body.pop("max_tokens")
        if max_tokens is not None and "max_completion_tokens" not in body:
            body["max_completion_tokens"] = max_tokens
    return body


def force_gpt6_luna_body(raw_body, model=GPT6_LUNA_MODEL, keep_client_reasoning=True):
    """Bytes in, bytes out. Malformed or non-object JSON is returned unchanged so OpenAI reports the error itself."""
    try:
        body = json.loads(raw_body or b"{}")
    except (ValueError, TypeError):
        return raw_body
    if not isinstance(body, dict):
        return raw_body
    return json.dumps(normalize_gpt6_luna_body(body, model, keep_client_reasoning)).encode("utf-8")
