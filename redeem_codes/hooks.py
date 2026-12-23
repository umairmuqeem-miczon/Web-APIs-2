"""
A tiny, generic success-hook registry for the managed redeem flow.

A project (e.g. Genora, in genora_proxy) can register a callback that runs AFTER a
successful redeem, to do project-specific work (Genora writes a reviewer-access
grant). This keeps the project logic out of the shared ``redeem_codes`` engine:
``redeem_code()`` is untouched, and a project that registers no hook is unaffected
(``fire_redeem_success`` is a no-op). Hooks must never break a valid redeem, so
every call is guarded.
"""
import json
import logging

logger = logging.getLogger(__name__)

_hooks = []


def register_redeem_success_hook(fn):
    """Register ``fn(project, request, body)`` to run after a successful redeem."""
    if fn not in _hooks:
        _hooks.append(fn)


def fire_redeem_success(project, request):
    """Run the registered hooks for a successful redeem. No-op when none are
    registered. Parses the (already-read) request body once and passes it on.
    Never raises."""
    if not _hooks:
        return
    try:
        body = json.loads(request.body or b"{}")
        if not isinstance(body, dict):
            body = {}
    except Exception:
        body = {}
    for fn in _hooks:
        try:
            fn(project, request, body)
        except Exception:
            logger.exception("redeem success hook failed: %r", fn)
