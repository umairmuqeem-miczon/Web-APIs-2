"""
Envelope encryption for the backend's own secret store.

The industrial pattern the secret-management plan is built on: each secret value
is encrypted with its own random **data key (DEK)**; the DEK is then wrapped by a
**key-encryption key (KEK)** that lives OUTSIDE the database (an env var here, a
KMS later). A database dump alone therefore cannot decrypt anything — the wrapped
DEKs are useless without the KEK.

- KEK: ``settings.SECRET_STORE_KEYS`` — a list of urlsafe-base64 Fernet keys,
  newest first, wrapped in ``MultiFernet``. New wraps use the first key; unwrap
  tries every key. Rotation re-wraps the small DEK tokens (``rewrap_*``) WITHOUT
  rewriting any value ciphertext.
- DEK: a fresh ``Fernet.generate_key()`` per secret, never stored unwrapped.
- Functions **raise** on failure (never silently return "") — a vault that hands
  back an empty secret is a production incident waiting to happen.

This is deliberately independent of ``SECRET_KEY``: rotating Django's SECRET_KEY
must never make stored secrets undecryptable.
"""
from __future__ import annotations

import base64
import hashlib
import logging
from functools import lru_cache
from typing import List, Tuple

from cryptography.fernet import Fernet, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

logger = logging.getLogger(__name__)


class SecretStoreError(Exception):
    """Raised when a backend secret cannot be encrypted or decrypted."""


def _derive_dev_kek() -> str:
    """Last-resort KEK for local development ONLY (DEBUG). Never used in prod."""
    digest = hashlib.sha256(
        b"backend-secrets-store-dev-kek::" + settings.SECRET_KEY.encode("utf-8")
    ).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii")


def _load_kek_keys() -> List[str]:
    keys = list(getattr(settings, "SECRET_STORE_KEYS", []) or [])
    keys = [k.strip() for k in keys if k and k.strip()]
    if keys:
        return keys
    if getattr(settings, "DEBUG", False):
        logger.warning(
            "SECRET_STORE_KEYS is not set — falling back to a SECRET_KEY-derived dev "
            "KEK. Local development only; set SECRET_STORE_KEYS in every real environment."
        )
        return [_derive_dev_kek()]
    raise ImproperlyConfigured(
        "SECRET_STORE_KEYS must be set (a list of urlsafe-base64 Fernet keys, newest "
        "first) to use the backend secret store."
    )


@lru_cache(maxsize=1)
def _kek() -> MultiFernet:
    try:
        return MultiFernet([Fernet(k.encode("ascii")) for k in _load_kek_keys()])
    except (ValueError, TypeError) as exc:
        raise ImproperlyConfigured(
            "SECRET_STORE_KEYS contains an invalid Fernet key "
            "(expected 32 url-safe base64-encoded bytes)."
        ) from exc


def reset_key_cache() -> None:
    """Clear the cached KEK (tests + the rotation command)."""
    _kek.cache_clear()


def generate_key() -> str:
    """A fresh Fernet key (for generating a KEK, docs/ops convenience)."""
    return Fernet.generate_key().decode("ascii")


# ── envelope: text values ─────────────────────────────────────────────────────
def encrypt_value(plaintext: str) -> Tuple[str, str]:
    """Return ``(ciphertext, wrapped_dek)`` for a text secret.

    A fresh DEK encrypts the value; the KEK wraps the DEK. Empty value → ("","").
    """
    if plaintext is None or plaintext == "":
        return "", ""
    try:
        dek = Fernet.generate_key()
        ciphertext = Fernet(dek).encrypt(plaintext.encode("utf-8")).decode("ascii")
        wrapped = _kek().encrypt(dek).decode("ascii")
        return ciphertext, wrapped
    except Exception as exc:  # noqa: BLE001 — re-raised as a typed error
        logger.error("Backend secret encryption failed: %s", exc)
        raise SecretStoreError("Failed to encrypt secret value") from exc


def decrypt_value(ciphertext: str, wrapped_dek: str) -> str:
    """Unwrap the DEK with the KEK, then decrypt the value. Empty → ""."""
    if not ciphertext or not wrapped_dek:
        return ""
    try:
        dek = _kek().decrypt(wrapped_dek.encode("ascii"))
        return Fernet(dek).decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        logger.error("Backend secret decryption failed: %s", exc)
        raise SecretStoreError("Failed to decrypt secret value") from exc


# ── envelope: file (bytes) values ─────────────────────────────────────────────
def encrypt_bytes(data: bytes) -> Tuple[str, str]:
    """Return ``(ciphertext_b64ascii, wrapped_dek)`` for file bytes. Empty → ("","")."""
    if not data:
        return "", ""
    try:
        dek = Fernet.generate_key()
        ciphertext = Fernet(dek).encrypt(data).decode("ascii")
        wrapped = _kek().encrypt(dek).decode("ascii")
        return ciphertext, wrapped
    except Exception as exc:  # noqa: BLE001
        logger.error("Backend secret file encryption failed: %s", exc)
        raise SecretStoreError("Failed to encrypt secret file") from exc


def decrypt_bytes(ciphertext: str, wrapped_dek: str) -> bytes:
    """Unwrap the DEK, then decrypt file bytes. Empty → b""."""
    if not ciphertext or not wrapped_dek:
        return b""
    try:
        dek = _kek().decrypt(wrapped_dek.encode("ascii"))
        return Fernet(dek).decrypt(ciphertext.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        logger.error("Backend secret file decryption failed: %s", exc)
        raise SecretStoreError("Failed to decrypt secret file") from exc


# ── KEK rotation: re-wrap the DEK only (ciphertext untouched) ──────────────────
def rewrap_dek(wrapped_dek: str) -> str:
    """Re-wrap a DEK token onto the newest KEK. Value ciphertext is NOT rewritten."""
    if not wrapped_dek:
        return ""
    try:
        return _kek().rotate(wrapped_dek.encode("ascii")).decode("ascii")
    except Exception as exc:  # noqa: BLE001
        logger.error("Backend secret DEK re-wrap failed: %s", exc)
        raise SecretStoreError("Failed to re-wrap secret DEK") from exc
