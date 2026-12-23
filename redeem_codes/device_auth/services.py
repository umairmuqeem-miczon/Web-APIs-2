"""Business logic for keystore device enrollment of one project (kept out of the views)."""
import base64
import hashlib
import secrets
from datetime import timedelta

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.db import transaction
from django.utils import timezone

from redeem_codes.models import Device, EnrollmentChallenge

from . import attestation
from .conf import get_conf


def issue_challenge(project, client_ip=""):
    """Create and persist a one-time enrollment challenge for `project`. Returns (b64, ttl)."""
    cfg = get_conf(project)
    challenge_b64 = base64.b64encode(secrets.token_bytes(32)).decode()
    EnrollmentChallenge.objects.create(
        project=project.id,
        challenge=challenge_b64,
        expires_at=timezone.now() + timedelta(seconds=cfg["CHALLENGE_TTL_SECONDS"]),
        client_ip=client_ip or "",
    )
    return challenge_b64, cfg["CHALLENGE_TTL_SECONDS"]


def _public_key_pem_and_fingerprint(public_key):
    pem = public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    spki_der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return pem, hashlib.sha256(spki_der).hexdigest()


def enroll_device(project, *, certificates_b64, challenge_b64, client_info=None, client_ip=""):
    """Validate an attestation and register (or return) the device of `project`.

    Raises `attestation.AttestationError` for anything the caller should surface as a 400. Governed by
    `<PROJECT_ID>_DEVICE_AUTH`:
      * monitor mode (default): enroll even if the attestation can't be fully validated, recording what was learned.
      * ENFORCE_ATTESTATION: reject if the chain/challenge don't validate.
      * REQUIRE_HARDWARE_SECURITY: reject non-TEE/StrongBox keys.
    A challenge issued for another project is "unknown" here.
    """
    cfg = get_conf(project)

    # Consume the challenge atomically (single use).
    with transaction.atomic():
        try:
            challenge = EnrollmentChallenge.objects.select_for_update().get(
                challenge=challenge_b64, project=project.id
            )
        except EnrollmentChallenge.DoesNotExist:
            raise attestation.AttestationError("Unknown challenge.")
        if challenge.consumed_at is not None:
            raise attestation.AttestationError("Challenge already used.")
        if challenge.expires_at < timezone.now():
            raise attestation.AttestationError("Challenge expired.")
        challenge.consumed_at = timezone.now()
        challenge.save(update_fields=["consumed_at"])

    try:
        cert_ders = [base64.b64decode(c, validate=True) for c in certificates_b64]
        expected_challenge = base64.b64decode(challenge_b64, validate=True)
    except Exception:
        raise attestation.AttestationError("Invalid Base64 in request.")

    # The leaf key must be a loadable EC P-256 key whatever the attestation
    # outcome: it is what request signatures are verified with.
    try:
        leaf_public_key = attestation.load_leaf_public_key(cert_ders[0])
    except Exception:
        raise attestation.AttestationError("Could not read the leaf certificate.")
    attestation.ensure_ec_p256(leaf_public_key)

    result = None
    attestation_error = None
    try:
        result = attestation.verify_attestation(
            cert_ders,
            expected_challenge,
            extra_root_dir=cfg["EXTRA_ROOT_CERTS_DIR"],
            verify_challenge=cfg["VERIFY_CHALLENGE_IN_ATTESTATION"],
            check_revocation=cfg["CHECK_REVOCATION"],
            status_url=cfg["REVOCATION_STATUS_URL"],
            revocation_cache_seconds=cfg["REVOCATION_CACHE_SECONDS"],
        )
    except attestation.AttestationError as exc:
        attestation_error = str(exc)

    if result is not None:
        public_key = result.public_key
        fields = dict(
            attestation_verified=True,
            hardware_backed=result.hardware_backed,
            security_level=result.security_level,
            attestation_security_level=result.attestation_security_level,
            verified_boot_state=result.verified_boot_state,
            device_locked=result.device_locked,
            attestation_version=result.attestation_version,
            keymaster_version=result.keymaster_version,
            os_version=result.os_version,
        )
    else:
        if cfg["ENFORCE_ATTESTATION"]:
            raise attestation.AttestationError(
                f"Attestation verification failed: {attestation_error}"
            )
        public_key = leaf_public_key
        fields = dict(
            attestation_verified=False,
            hardware_backed=False,
            security_level="unknown",
            attestation_security_level="unknown",
        )

    if (
        cfg["ENFORCE_ATTESTATION"]
        and cfg["REQUIRE_HARDWARE_SECURITY"]
        and not fields["hardware_backed"]
    ):
        raise attestation.AttestationError("Device key is not hardware-backed (TEE/StrongBox).")

    pem, fingerprint = _public_key_pem_and_fingerprint(public_key)

    # Idempotent: re-enrolling the same key returns the existing device of this project with refreshed attestation metadata.
    defaults = dict(public_key_pem=pem, client_info=client_info or {}, **fields)
    device, created = Device.objects.get_or_create(
        project=project.id, public_key_fingerprint=fingerprint, defaults=defaults
    )
    if not created:
        for key, value in fields.items():
            setattr(device, key, value)
        if client_info:
            device.client_info = client_info
        device.save(update_fields=list(fields.keys()) + ["client_info"])

    return device
