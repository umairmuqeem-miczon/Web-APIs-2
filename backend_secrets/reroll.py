"""
Tier 2 (bootstrap / env-only) delivery.

Tier 2 secrets (DB URL, SECRET_KEY, the KEK itself, SDKs that can only read their
own env var) cannot be served live from the DB, so they are written to a MANAGED
env fragment and applied by a health-gated blue/green re-roll.

Safety first:
- We never rewrite the app's main ``.env``. We write ONLY the managed keys to
  ``SECRETS_DIR/managed.<env>.env`` atomically; the deploy composes it over the
  base env. This cannot drop unmanaged keys.
- The re-roll is OFF by default. It runs only when ``SECRET_REROLL_COMMAND`` is
  set, and then as a detached process (the command is expected to be the
  health-gated blue/green script, which keeps the old container on a bad value).
  When unset we write a ``managed.<env>.env.pending`` marker and report
  ``deferred`` so nothing executes in an unprepared environment.
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess
from typing import Dict

from django.conf import settings

logger = logging.getLogger(__name__)


def _secrets_dir() -> str:
    return getattr(settings, "SECRETS_DIR", os.path.join(getattr(settings, "BASE_DIR", "."), "secrets"))


def _needs_quoting(value: str) -> bool:
    return value == "" or any(c in value for c in " \t\n\r\"'#=") or value != value.strip()


def _format_env_line(key: str, value: str) -> str:
    if value and not _needs_quoting(value):
        return f"{key}={value}"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "")
    return f'{key}="{escaped}"'


def render_managed_env(env_values: Dict[str, str]) -> str:
    lines = [_format_env_line(k, env_values[k]) for k in sorted(env_values)]
    return "\n".join(lines) + ("\n" if lines else "")


def _atomic_write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def apply_tier2(project_key: str, environment: str, env_values: Dict[str, str]) -> str:
    """Write the managed env fragment and (optionally) trigger the re-roll.

    Returns one of ``"triggered"``, ``"deferred"`` or ``"failed"``. Never logs values.
    """
    base = _secrets_dir()
    fragment_path = os.path.join(base, f"managed.{environment}.env")
    try:
        _atomic_write(fragment_path, render_managed_env(env_values))
    except OSError as exc:
        logger.error("Tier-2 env fragment write failed for %s/%s: %s", project_key, environment, exc)
        return "failed"

    command = getattr(settings, "SECRET_REROLL_COMMAND", "") or ""
    if not command:
        # Nothing executes: record intent for an external watcher/deploy to pick up.
        try:
            _atomic_write(fragment_path + ".pending", environment)
        except OSError:
            pass
        logger.info("Tier-2 re-roll deferred (SECRET_REROLL_COMMAND unset) for %s/%s",
                    project_key, environment)
        return "deferred"

    try:
        # Detached: the request returns promptly; the command owns health-gating.
        subprocess.Popen(  # noqa: S603 — command is operator-configured, not user input
            shlex.split(command) + [environment],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        logger.info("Tier-2 re-roll triggered for %s/%s", project_key, environment)
        return "triggered"
    except Exception as exc:  # noqa: BLE001
        logger.error("Tier-2 re-roll command failed to start for %s/%s: %s",
                     project_key, environment, exc)
        return "failed"
