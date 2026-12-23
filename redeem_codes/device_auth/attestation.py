"""Android Key Attestation verification (server side).

Responsibilities:
  1. Validate the X.509 certificate chain cryptographically, up to a *pinned*
     Google hardware attestation root (we pin by the root's SPKI SHA-256 so a
     re-issued root cert with the same key still matches).
  2. Parse the attestation extension (OID 1.3.6.1.4.1.11129.2.1.17) on the leaf
     and extract: the attestation challenge, the key's security level, and
     (best effort) verified-boot / device-locked signals.
  3. Confirm the challenge we issued is the one baked into the certificate.

On-device validation is untrustworthy on a rooted device, which is exactly why
this is done on the server against a pinned root — per Google's guidance.
"""
import datetime
import glob
import hashlib
import json
import os
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import der

ATTESTATION_EXTENSION_OID = "1.3.6.1.4.1.11129.2.1.17"
ROOTS_DIR = os.path.join(os.path.dirname(__file__), "roots")

SECURITY_LEVELS = {0: "software", 1: "trusted_environment", 2: "strongbox"}
VERIFIED_BOOT_STATES = {0: "verified", 1: "self_signed", 2: "unverified", 3: "failed"}

# AuthorizationList context-tag numbers (see KeyMint attestation schema).
TAG_PURPOSE = 1
TAG_ALGORITHM = 2
TAG_OS_VERSION = 705
TAG_OS_PATCHLEVEL = 706
TAG_ROOT_OF_TRUST = 704


class AttestationError(Exception):
    """Raised for any failure to validate or parse an attestation."""


class AttestationResult:
    __slots__ = (
        "leaf", "public_key", "security_level", "attestation_security_level",
        "attestation_version", "keymaster_version", "verified_boot_state",
        "device_locked", "os_version", "raw",
    )

    def __init__(self, **kw):
        for name in self.__slots__:
            setattr(self, name, kw.get(name))

    @property
    def hardware_backed(self):
        return self.security_level in ("trusted_environment", "strongbox")


# ---------------------------------------------------------------------------
# Trusted roots
# ---------------------------------------------------------------------------
def _spki_sha256(cert):
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest()


def _load_pem_certs(data):
    # cryptography >= 39 ships the plural loader.
    return x509.load_pem_x509_certificates(data)


def load_trusted_roots(extra_dir=None):
    """Load every trusted root certificate (bundled Google root + optional extra)."""
    certs = []
    for directory in (ROOTS_DIR, extra_dir):
        if not directory or not os.path.isdir(directory):
            continue
        for path in glob.glob(os.path.join(directory, "*.pem")):
            with open(path, "rb") as handle:
                certs.extend(_load_pem_certs(handle.read()))
    if not certs:
        raise AttestationError("no trusted attestation roots are configured")
    return certs


def trusted_root_spki_hashes(extra_dir=None):
    """SHA-256 of the SPKI of every trusted root (bundled + optional extra)."""
    return {_spki_sha256(cert) for cert in load_trusted_roots(extra_dir)}


# ---------------------------------------------------------------------------
# Chain verification
# ---------------------------------------------------------------------------
def verify_certificate_chain(certs, now=None, pinned_spki=frozenset()):
    """Verify a leaf-first chain's validity dates and adjacent signatures.

    A certificate whose public key is pinned (a Google attestation root) is
    trusted by key, not by its validity dates: devices provisioned with the
    2016 RSA root still send that (now expired) certificate, and Google
    re-issued the same key with a later expiry.

    Does NOT require the chain to physically include the self-signed root —
    anchoring to a trusted root is done separately (``anchor_to_trusted_root``),
    because Android's ``getCertificateChain()`` may omit the Google root.
    Raises AttestationError on any problem.
    """
    if len(certs) < 1:
        raise AttestationError("certificate chain is empty")

    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    for cert in certs:
        if _spki_sha256(cert) in pinned_spki:
            continue
        if cert.not_valid_before_utc > now:
            raise AttestationError("a certificate in the chain is not yet valid")
        if cert.not_valid_after_utc < now:
            raise AttestationError("a certificate in the chain has expired")

    for i in range(len(certs) - 1):
        child, parent = certs[i], certs[i + 1]
        try:
            child.verify_directly_issued_by(parent)
        except Exception as exc:  # InvalidSignature, name mismatch, unsupported alg
            raise AttestationError(f"broken certificate chain at position {i}: {exc}")


def anchor_to_trusted_root(chain_last, roots, now):
    """Ensure the end of the client chain is backed by a pinned Google root.

    Accepts two shapes:
      * the chain already includes the self-signed root (its SPKI is pinned), or
      * the chain ends at a cert that a pinned root directly issued (root omitted).
    Returns the trusted root certificate. Raises AttestationError otherwise.
    """
    last_spki = _spki_sha256(chain_last)

    # Case A: the client included the root itself.
    for root in roots:
        if _spki_sha256(root) == last_spki:
            try:
                chain_last.verify_directly_issued_by(chain_last)
            except Exception:
                raise AttestationError("included root is not self-signed")
            return root

    # Case B: the client omitted the root; find the pinned root that issued the
    # last provided certificate.
    for root in roots:
        if not (root.not_valid_before_utc <= now <= root.not_valid_after_utc):
            continue
        try:
            chain_last.verify_directly_issued_by(root)
        except Exception:
            continue
        return root

    raise AttestationError(
        "attestation chain does not anchor to a trusted Google hardware "
        "attestation root"
    )


# ---------------------------------------------------------------------------
# Attestation extension parsing
# ---------------------------------------------------------------------------
def parse_key_description(ext_bytes):
    """Parse the KeyDescription SEQUENCE from the attestation extension value."""
    seq = der.read_one(ext_bytes)
    if not seq.is_sequence:
        raise AttestationError("attestation extension is not a SEQUENCE")

    items = seq.children()
    if len(items) < 8:
        raise AttestationError("KeyDescription has fewer fields than expected")

    return {
        "attestation_version": items[0].as_int(),
        "attestation_security_level": SECURITY_LEVELS.get(items[1].as_int(), "unknown"),
        "keymaster_version": items[2].as_int(),
        "keymaster_security_level": SECURITY_LEVELS.get(items[3].as_int(), "unknown"),
        "attestation_challenge": bytes(items[4].content),  # OCTET STRING content
        "software_enforced": _parse_authorization_list(items[6]),
        "tee_enforced": _parse_authorization_list(items[7]),
    }


def _parse_authorization_list(seq_element):
    """Parse the subset of AuthorizationList fields we use.

    Fields are ``[tag] EXPLICIT``, so each element's content is the inner value.
    """
    data = {}
    if not seq_element.constructed:
        return data
    for child in seq_element.children():
        if child.tag_class != der.CLASS_CONTEXT:
            continue
        tag = child.tag_number
        try:
            if tag == TAG_ROOT_OF_TRUST:
                data["root_of_trust"] = _parse_root_of_trust(child.content)
            elif tag == TAG_OS_VERSION:
                data["os_version"] = der.read_one(child.content).as_int()
            elif tag == TAG_OS_PATCHLEVEL:
                data["os_patch_level"] = der.read_one(child.content).as_int()
            elif tag == TAG_ALGORITHM:
                data["algorithm"] = der.read_one(child.content).as_int()
            elif tag == TAG_PURPOSE:
                inner = der.read_one(child.content)
                data["purposes"] = [e.as_int() for e in inner.children()]
        except der.DERError:
            # A field we don't strictly need failed to parse; skip it rather
            # than failing the whole attestation.
            continue
    return data


def _parse_root_of_trust(content):
    seq = der.read_one(content)
    items = seq.children()
    rot = {}
    if len(items) >= 1:
        rot["verified_boot_key"] = items[0].content.hex()
    if len(items) >= 2:
        rot["device_locked"] = items[1].as_bool()
    if len(items) >= 3:
        rot["verified_boot_state"] = VERIFIED_BOOT_STATES.get(items[2].as_int(), "unknown")
    return rot


# ---------------------------------------------------------------------------
# Revocation (optional)
# ---------------------------------------------------------------------------
_revocation_cache = {"fetched_at": 0.0, "entries": {}}
_revocation_lock = threading.Lock()


def _load_revocation_entries(status_url, cache_seconds):
    now = time.time()
    with _revocation_lock:
        if now - _revocation_cache["fetched_at"] < cache_seconds and _revocation_cache["entries"]:
            return _revocation_cache["entries"]
    # Import here so the dependency is only needed when revocation is enabled.
    import requests

    resp = requests.get(status_url, timeout=5)
    resp.raise_for_status()
    entries = json.loads(resp.text).get("entries", {})
    with _revocation_lock:
        _revocation_cache["fetched_at"] = now
        _revocation_cache["entries"] = entries
    return entries


def is_revoked(cert, status_url, cache_seconds=3600):
    """True if ``cert``'s serial appears (REVOKED/SUSPENDED) in Google's list.

    Network/parse failures return False (fail-open) so a Google outage cannot
    lock out enrollment; callers log the condition.
    """
    try:
        entries = _load_revocation_entries(status_url, cache_seconds)
    except Exception:
        return False
    serial_hex = format(cert.serial_number, "x")
    entry = entries.get(serial_hex) or entries.get(serial_hex.lstrip("0"))
    return bool(entry)


# ---------------------------------------------------------------------------
# High-level entry point
# ---------------------------------------------------------------------------
def verify_attestation(
    cert_ders,
    expected_challenge,
    *,
    extra_root_dir=None,
    verify_challenge=True,
    check_revocation=False,
    status_url=None,
    revocation_cache_seconds=3600,
    now=None,
):
    """Fully validate an attestation chain and return an AttestationResult.

    Raises AttestationError on any validation failure. ``cert_ders`` is a
    leaf-first list of DER-encoded certificates; ``expected_challenge`` is the
    raw bytes of the challenge we issued for this enrollment.
    """
    if not cert_ders:
        raise AttestationError("no certificates were provided")

    certs = []
    for raw in cert_ders:
        try:
            certs.append(x509.load_der_x509_certificate(raw))
        except Exception as exc:
            raise AttestationError(f"could not parse a certificate: {exc}")

    leaf = certs[0]

    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    roots = load_trusted_roots(extra_root_dir)
    verify_certificate_chain(
        certs, now=now, pinned_spki={_spki_sha256(root) for root in roots}
    )
    anchor_to_trusted_root(certs[-1], roots, now)

    try:
        ext = leaf.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(ATTESTATION_EXTENSION_OID)
        )
    except x509.ExtensionNotFound:
        raise AttestationError("leaf certificate has no key attestation extension")

    key_desc = parse_key_description(ext.value.value)

    if verify_challenge and key_desc["attestation_challenge"] != expected_challenge:
        raise AttestationError("attestation challenge does not match the issued challenge")

    if check_revocation and status_url:
        # Check every cert except the pinned root.
        for cert in certs[:-1]:
            if is_revoked(cert, status_url, revocation_cache_seconds):
                raise AttestationError("a certificate in the chain has been revoked")

    rot = (
        key_desc["tee_enforced"].get("root_of_trust")
        or key_desc["software_enforced"].get("root_of_trust")
        or {}
    )
    return AttestationResult(
        leaf=leaf,
        public_key=leaf.public_key(),
        security_level=key_desc["keymaster_security_level"],
        attestation_security_level=key_desc["attestation_security_level"],
        attestation_version=key_desc["attestation_version"],
        keymaster_version=key_desc["keymaster_version"],
        verified_boot_state=rot.get("verified_boot_state"),
        device_locked=rot.get("device_locked"),
        os_version=(
            key_desc["tee_enforced"].get("os_version")
            or key_desc["software_enforced"].get("os_version")
        ),
        raw=key_desc,
    )


def load_leaf_public_key(cert_der):
    """Load just the leaf public key, used in monitor mode when attestation
    could not be fully validated but we still want to register the key."""
    cert = x509.load_der_x509_certificate(cert_der)
    return cert.public_key()


def ensure_ec_p256(public_key):
    """Reject anything that is not an EC P-256 public key (our signing curve)."""
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise AttestationError("device key is not an EC key")
    if not isinstance(public_key.curve, ec.SECP256R1):
        raise AttestationError("device key is not on the P-256 curve")
    return public_key
