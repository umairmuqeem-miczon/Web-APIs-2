"""Keystore device-auth configuration of a project, with safe defaults.

Overrides come from `settings.<PROJECT_ID>_DEVICE_AUTH` (a dict built from `<PROJECT_ID>_*` environment variables in
core/settings.py).
"""

DEFAULTS = {
    # --- Attestation enforcement (monitor mode by default) -----------------
    # False: enrollment succeeds for any valid EC P-256 key; the attestation
    # outcome is recorded but never used to reject. Flip to True once real
    # devices are confirmed to attest cleanly.
    "ENFORCE_ATTESTATION": False,
    # When enforcing, also require the key to be TEE/StrongBox backed.
    "REQUIRE_HARDWARE_SECURITY": False,

    "HARDWARE_SECURITY_LEVELS": ("trusted_environment", "strongbox"),
    "VERIFY_CHALLENGE_IN_ATTESTATION": True,

    # --- Freshness / replay -------------------------------------------------
    "CHALLENGE_TTL_SECONDS": 300,
    "REQUEST_TIMESTAMP_SKEW_SECONDS": 300,
    "NONCE_TTL_SECONDS": 600,
    "LAST_SEEN_THROTTLE_SECONDS": 300,

    # --- Revocation ---------------------------------------------------------
    "CHECK_REVOCATION": False,
    "REVOCATION_STATUS_URL": "https://android.googleapis.com/attestation/status",
    "REVOCATION_CACHE_SECONDS": 3600,

    # Extra directory of trusted root PEMs (added to the bundled Google roots).
    "EXTRA_ROOT_CERTS_DIR": None,
}


def get_conf(project):
    cfg = dict(DEFAULTS)
    cfg.update(project.setting("DEVICE_AUTH", None) or {})
    return cfg
