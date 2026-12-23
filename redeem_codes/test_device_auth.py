"""Tests for the keystore device authentication of the shared redeem-code engine.

Every request-signing and enrollment test runs once per registered project,
so each project is proven to behave identically with its own signing scheme, tables and URL prefix.

Run with:  python manage.py test redeem_codes
Tests that need optional files (the Google sample attestation chain) skip
instead of failing when the files are absent.
"""

import base64
import datetime
import hashlib
import json
import os
import time
from datetime import timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase

from redeem_codes.device_auth import attestation, services
from redeem_codes.device_auth.attestation import AttestationError
from redeem_codes.device_auth.canonical import build_signing_message
from redeem_codes.device_testing import SignedClientMixin, make_device, sign_headers
from redeem_codes.models import Device, EnrollmentChallenge
from redeem_codes.testing_registry import PROJECTS, setUpModule, tearDownModule  # noqa: F401

LOCMEM = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "redeem-device-auth-tests",
    }
}
MONITOR = {"ENFORCE_ATTESTATION": False}


class RequestSigningTestsBase(SignedClientMixin):
    # URL / PROJECT are set per project by the generator at the bottom of this module.

    def setUp(self):
        cache.clear()
        self.enroll_test_device()

    def assert_rejected(self, response, message):
        self.assertEqual(response.status_code, 401, response.content)
        body = response.json()["error"]
        self.assertEqual(body["code"], 401)
        self.assertEqual(body["type"], "unauthorized")
        self.assertNotIn("reason", body)
        self.assertIn(message, body["message"])
        self.assertEqual(response["WWW-Authenticate"], "Signature")

    def test_valid_signature_is_accepted(self):
        self.assertEqual(self.get_auth(self.URL).status_code, 200)

    def test_valid_signature_with_query_string(self):
        self.assertEqual(self.get_auth(self.URL + "?x=1&y=2").status_code, 200)

    def test_no_headers_is_rejected(self):
        res = self.client.get(self.URL, secure=True)
        self.assert_rejected(res, "Missing device auth headers")

    def test_partial_headers_are_rejected(self):
        headers = sign_headers(self.PROJECT, self.device, self.device_key, method="GET", path=self.URL)
        headers.pop("HTTP_X_SIGNATURE")
        self.assert_rejected(self.client.get(self.URL, secure=True, **headers), "Missing device auth headers")

    def test_tampered_signature_is_rejected(self):
        res = self.signed("GET", self.URL, tamper=True)
        self.assert_rejected(res, "Signature verification failed")

    def test_garbage_signature_is_rejected(self):
        headers = sign_headers(self.PROJECT, self.device, self.device_key, method="GET", path=self.URL)
        headers["HTTP_X_SIGNATURE"] = "!!!not-base64!!!"
        self.assert_rejected(self.client.get(self.URL, secure=True, **headers), "Malformed X-Signature")

    def test_replayed_nonce_is_rejected(self):
        first = self.signed("GET", self.URL, nonce="fixed-nonce-0001")
        self.assertEqual(first.status_code, 200)
        second = self.signed("GET", self.URL, nonce="fixed-nonce-0001")
        self.assert_rejected(second, "Replay detected")

    def test_invalid_signature_does_not_burn_the_nonce(self):
        bad = self.signed("GET", self.URL, nonce="fixed-nonce-0002", tamper=True)
        self.assert_rejected(bad, "Signature verification failed")
        good = self.signed("GET", self.URL, nonce="fixed-nonce-0002")
        self.assertEqual(good.status_code, 200)

    def test_stale_timestamp_is_rejected(self):
        res = self.signed("GET", self.URL, timestamp=int(time.time()) - 3600)
        self.assert_rejected(res, "outside the allowed window")

    def test_future_timestamp_is_rejected(self):
        res = self.signed("GET", self.URL, timestamp=int(time.time()) + 3600)
        self.assert_rejected(res, "outside the allowed window")

    def test_short_nonce_is_rejected(self):
        self.assert_rejected(self.signed("GET", self.URL, nonce="abc"), "Invalid X-Nonce")

    def test_unknown_device_is_rejected(self):
        ghost, ghost_key = make_device(self.PROJECT)
        ghost.delete()
        headers = sign_headers(self.PROJECT, ghost, ghost_key, method="GET", path=self.URL)
        self.assert_rejected(self.client.get(self.URL, secure=True, **headers), "Unknown device")

    def test_malformed_device_id_is_rejected(self):
        headers = sign_headers(self.PROJECT, self.device, self.device_key, method="GET", path=self.URL)
        headers["HTTP_X_DEVICE_ID"] = "not-a-uuid"
        self.assert_rejected(self.client.get(self.URL, secure=True, **headers), "Unknown device")

    def test_blocked_device_is_rejected(self):
        Device.objects.filter(pk=self.device.pk).update(status="blocked")
        self.assert_rejected(self.signed("GET", self.URL), "Device is blocked")

    def test_signature_is_bound_to_the_path(self):
        # a signature made for /redeem must not open /status
        headers = sign_headers(self.PROJECT, self.device, self.device_key, method="GET", path=self.PROJECT.prefix + "redeem")
        res = self.client.get(self.URL, secure=True, **headers)
        self.assert_rejected(res, "Signature verification failed")

    def test_signature_is_bound_to_the_query_string(self):
        headers = sign_headers(
            self.PROJECT, self.device, self.device_key, method="GET", path=self.URL, query_string="a=1"
        )
        res = self.client.get(self.URL + "?a=2", secure=True, **headers)
        self.assert_rejected(res, "Signature verification failed")

    def test_signature_is_bound_to_the_http_method(self):
        headers = sign_headers(self.PROJECT, self.device, self.device_key, method="POST", path=self.URL)
        res = self.client.get(self.URL, secure=True, **headers)
        self.assert_rejected(res, "Signature verification failed")

    def test_signature_is_bound_to_the_body(self):
        url = self.PROJECT.prefix + "redeem"
        signed_body = json.dumps({"code": "AAAA-1111"}).encode()
        headers = sign_headers(
            self.PROJECT, self.device, self.device_key, method="POST", path=url, body=signed_body
        )
        res = self.client.post(
            url, data=json.dumps({"code": "BBBB-2222"}).encode(),
            content_type="application/json", secure=True, **headers,
        )
        self.assert_rejected(res, "Signature verification failed")

    def test_signature_from_another_device_key_is_rejected(self):
        _other, other_key = make_device(self.PROJECT)
        headers = sign_headers(self.PROJECT, self.device, other_key, method="GET", path=self.URL)
        self.assert_rejected(self.client.get(self.URL, secure=True, **headers), "Signature verification failed")

    def test_football_reels_scheme_signature_is_rejected(self):
        """A signature made with Football Reels' `AVD1` prefix never verifies."""
        self.assertNotEqual(self.PROJECT.scheme, "AVD1")
        ts, nonce = str(int(time.time())), "avd1-nonce-0001"
        legacy = "\n".join([
            "AVD1", "GET", self.URL, "", str(self.device.id), ts, nonce,
            hashlib.sha256(b"").hexdigest(),
        ]).encode()
        sig = self.device_key.sign(legacy, ec.ECDSA(hashes.SHA256()))
        headers = {
            "HTTP_X_DEVICE_ID": str(self.device.id), "HTTP_X_TIMESTAMP": ts,
            "HTTP_X_NONCE": nonce, "HTTP_X_SIGNATURE": base64.b64encode(sig).decode(),
        }
        self.assert_rejected(self.client.get(self.URL, secure=True, **headers), "Signature verification failed")

    def test_old_hmac_authorization_header_no_longer_works(self):
        res = self.client.get(
            self.URL, secure=True, HTTP_AUTHORIZATION="HMAC-SHA256 key:1:nonce1234:deadbeef"
        )
        self.assert_rejected(res, "Missing device auth headers")

    def test_enrollment_endpoints_work_without_a_signature(self):
        res = self.client.post(self.PROJECT.prefix + "auth/challenge", secure=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn("challenge", res.json())

    def test_every_app_route_requires_a_signature(self):
        """Every route except the two enrollment bootstrap routes must answer 401 to an unsigned request (guards against a
        view forgetting the keystore mixin)."""
        for route in ("redeem", "status"):
            for method in ("GET", "POST"):
                res = self.client.generic(method, self.PROJECT.prefix + route, secure=True)
                self.assertEqual(res.status_code, 401, f"{method} {route} answered {res.status_code}")

    def test_a_signature_made_with_another_projects_scheme_is_rejected(self):
        for other in PROJECTS:
            if other.id == self.PROJECT.id:
                continue
            headers = sign_headers(self.PROJECT, self.device, self.device_key, method="GET", path=self.URL,
                                   scheme=other.scheme)
            self.assert_rejected(self.client.get(self.URL, secure=True, **headers), "Signature verification failed")


# ---------------------------------------------------------------------------
# Enrollment
# ---------------------------------------------------------------------------
def _self_signed_cert(private_key, cn="test-device"):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(private_key, hashes.SHA256())
    )


def _b64(cert):
    return base64.b64encode(cert.public_bytes(Encoding.DER)).decode()


class EnrollmentTestsBase:
    def test_challenge_enroll_then_sign(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        challenge, ttl = services.issue_challenge(self.PROJECT)
        self.assertGreater(ttl, 0)
        cert = _b64(_self_signed_cert(priv))
        device = services.enroll_device(self.PROJECT, certificates_b64=[cert, cert], challenge_b64=challenge)
        self.assertFalse(device.attestation_verified)
        self.assertEqual(device.security_level, "unknown")

    def test_challenge_is_single_use(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        challenge, _ = services.issue_challenge(self.PROJECT)
        cert = _b64(_self_signed_cert(priv))
        services.enroll_device(self.PROJECT, certificates_b64=[cert, cert], challenge_b64=challenge)
        with self.assertRaises(AttestationError):
            services.enroll_device(self.PROJECT, certificates_b64=[cert, cert], challenge_b64=challenge)

    def test_unknown_challenge_rejected(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        with self.assertRaises(AttestationError):
            services.enroll_device(
                self.PROJECT, certificates_b64=[cert, cert],
                challenge_b64=base64.b64encode(b"x" * 32).decode(),
            )

    def test_expired_challenge_rejected(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        ch = EnrollmentChallenge.objects.create(
            project=self.PROJECT.id,
            challenge=base64.b64encode(b"e" * 32).decode(),
            expires_at=timezone.now() - timedelta(seconds=1),
        )
        cert = _b64(_self_signed_cert(priv))
        with self.assertRaises(AttestationError):
            services.enroll_device(self.PROJECT, certificates_b64=[cert, cert], challenge_b64=ch.challenge)

    def test_re_enrolling_the_same_key_returns_the_same_device(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        first = services.enroll_device(
            self.PROJECT, certificates_b64=[cert, cert], challenge_b64=services.issue_challenge(self.PROJECT)[0])
        second = services.enroll_device(
            self.PROJECT, certificates_b64=[cert, cert], challenge_b64=services.issue_challenge(self.PROJECT)[0])
        self.assertEqual(first.pk, second.pk)
        self.assertEqual(Device.objects.count(), 1)

    def test_non_ec_key_rejected(self):
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = _b64(_self_signed_cert(rsa_key))
        with self.assertRaises(AttestationError):
            services.enroll_device(
                self.PROJECT, certificates_b64=[cert, cert], challenge_b64=services.issue_challenge(self.PROJECT)[0])

    def test_wrong_curve_rejected(self):
        priv = ec.generate_private_key(ec.SECP384R1())
        cert = _b64(_self_signed_cert(priv))
        with self.assertRaises(AttestationError):
            services.enroll_device(
                self.PROJECT, certificates_b64=[cert, cert], challenge_b64=services.issue_challenge(self.PROJECT)[0])

    def test_enforce_mode_rejects_unattested_key(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        with override_settings(**{f"{self.PROJECT.id}_DEVICE_AUTH": {"ENFORCE_ATTESTATION": True}}):
            with self.assertRaises(AttestationError):
                services.enroll_device(
                    self.PROJECT, certificates_b64=[cert, cert],
                    challenge_b64=services.issue_challenge(self.PROJECT)[0])

    def test_a_challenge_of_another_project_is_unknown_here(self):
        other = next(p for p in PROJECTS if p.id != self.PROJECT.id)
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        foreign_challenge = services.issue_challenge(other)[0]
        with self.assertRaises(AttestationError):
            services.enroll_device(self.PROJECT, certificates_b64=[cert, cert], challenge_b64=foreign_challenge)

    def test_the_same_key_enrolls_separately_in_each_project(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        devices = {}
        for project in PROJECTS:
            devices[project.id] = services.enroll_device(
                project, certificates_b64=[cert, cert], challenge_b64=services.issue_challenge(project)[0])
        self.assertEqual(len({d.pk for d in devices.values()}), len(PROJECTS))
        self.assertEqual({d.project for d in devices.values()}, {p.id for p in PROJECTS})

    def test_http_enroll_validates_input(self):
        res = self.client.post(
            self.PROJECT.prefix + "auth/enroll", data={"challenge": "x", "certificates": ["only-one"]},
            content_type="application/json", secure=True,
        )
        self.assertEqual(res.status_code, 400)

    def test_http_enroll_bad_attestation_is_400_not_500(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        res = self.client.post(
            self.PROJECT.prefix + "auth/enroll",
            data={"challenge": "unknown", "certificates": [cert, cert]},
            content_type="application/json", secure=True,
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("detail", res.json())

    def test_http_enroll_end_to_end(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        challenge = self.client.post(self.PROJECT.prefix + "auth/challenge", secure=True).json()["challenge"]
        res = self.client.post(
            self.PROJECT.prefix + "auth/enroll",
            data={"challenge": challenge, "certificates": [cert, cert],
                  "client_info": {"model": "Pixel"}},
            content_type="application/json", secure=True,
        )
        self.assertEqual(res.status_code, 201, res.content)
        body = res.json()
        self.assertEqual(body["status"], "active")
        self.assertTrue(Device.objects.filter(pk=body["device_id"]).exists())

    def test_oversized_client_info_rejected(self):
        priv = ec.generate_private_key(ec.SECP256R1())
        cert = _b64(_self_signed_cert(priv))
        challenge = services.issue_challenge(self.PROJECT)[0]
        res = self.client.post(
            self.PROJECT.prefix + "auth/enroll",
            data={"challenge": challenge, "certificates": [cert, cert],
                  "client_info": {"blob": "x" * 5000}},
            content_type="application/json", secure=True,
        )
        self.assertEqual(res.status_code, 400)


class PurgeChallengesCommandTests(TestCase):
    PROJECT = PROJECTS[0]

    def test_deletes_only_stale_challenges_of_every_project(self):
        from django.core.management import call_command

        now = timezone.now()
        old_expired = EnrollmentChallenge.objects.create(
            project=PROJECTS[0].id, challenge="old-expired", expires_at=now - timedelta(hours=3))
        old_used = EnrollmentChallenge.objects.create(
            project=PROJECTS[1].id, challenge="old-used", expires_at=now + timedelta(hours=1),
            consumed_at=now - timedelta(hours=3))
        fresh = EnrollmentChallenge.objects.create(
            project=PROJECTS[2].id, challenge="fresh", expires_at=now + timedelta(minutes=5))
        recently_expired = EnrollmentChallenge.objects.create(
            project=PROJECTS[3].id, challenge="recent", expires_at=now - timedelta(minutes=5))

        call_command("purge_redeem_challenges", stdout=open(os.devnull, "w"))

        remaining = set(EnrollmentChallenge.objects.values_list("challenge", flat=True))
        self.assertEqual(remaining, {fresh.challenge, recently_expired.challenge})
        self.assertNotIn(old_expired.challenge, remaining)
        self.assertNotIn(old_used.challenge, remaining)


# ---------------------------------------------------------------------------
# Attestation: Google's real sample chain
# ---------------------------------------------------------------------------
_FIXTURES = os.path.join(os.path.dirname(__file__), "device_auth", "tests_fixtures", "ec_tee_chain")


class GoogleSampleChainTests(SimpleTestCase):
    """Google's real EC/TEE sample chain (google/android-key-attestation).

    Its root is the 2016 RSA root, which EXPIRED on 2026-05-24. These tests run
    at the real current time on purpose: they prove a pinned root is trusted by
    key, so devices that still send the expired certificate keep working.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        files = [os.path.join(_FIXTURES, f"cert{i}.pem") for i in range(4)]
        cls.available = all(os.path.exists(f) for f in files)
        if not cls.available:
            return
        cls.certs = [x509.load_pem_x509_certificate(open(f, "rb").read()) for f in files]
        cls.ders = [c.public_bytes(Encoding.DER) for c in cls.certs]
        ext = cls.certs[0].extensions.get_extension_for_oid(
            x509.ObjectIdentifier(attestation.ATTESTATION_EXTENSION_OID)
        )
        cls.challenge = attestation.parse_key_description(ext.value.value)["attestation_challenge"]

    def setUp(self):
        if not self.available:
            self.skipTest("Google sample attestation chain fixtures are not present")

    def test_the_sample_root_certificate_is_expired(self):
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertLess(self.certs[3].not_valid_after_utc, now)

    def test_full_chain_with_expired_root_still_verifies(self):
        res = attestation.verify_attestation(self.ders, self.challenge)
        self.assertTrue(res.hardware_backed)
        self.assertEqual(res.security_level, "trusted_environment")

    def test_chain_with_root_omitted_still_anchors(self):
        res = attestation.verify_attestation(self.ders[:3], self.challenge)
        self.assertEqual(res.security_level, "trusted_environment")

    def test_leaf_only_rejected(self):
        with self.assertRaises(AttestationError):
            attestation.verify_attestation(self.ders[:1], self.challenge)

    def test_wrong_challenge_rejected(self):
        with self.assertRaises(AttestationError):
            attestation.verify_attestation(self.ders, b"not-the-challenge")

    def test_expired_intermediate_is_rejected(self):
        future = datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc)
        with self.assertRaises(AttestationError):
            attestation.verify_attestation(self.ders, self.challenge, now=future)

    def test_untrusted_root_rejected(self):
        """A chain that ends at a certificate Google did not issue is refused."""
        priv = ec.generate_private_key(ec.SECP256R1())
        rogue = _self_signed_cert(priv, "rogue-root")
        with self.assertRaises(AttestationError):
            attestation.verify_attestation(self.ders[:3] + [rogue.public_bytes(Encoding.DER)],
                                           self.challenge)

    def test_bundled_roots_are_valid_and_pinned(self):
        roots = attestation.load_trusted_roots()
        self.assertEqual(len(roots), 2)
        now = datetime.datetime.now(datetime.timezone.utc)
        for root in roots:
            self.assertGreater(root.not_valid_after_utc, now)
            root.verify_directly_issued_by(root)


# ---------------------------------------------------------------------------
# One concrete TestCase per project for every parametrized base class above
# ---------------------------------------------------------------------------
def _generate():
    for project in PROJECTS:
        settings_override = override_settings(CACHES=LOCMEM, **{f"{project.id}_DEVICE_AUTH": MONITOR})
        attrs = dict(PROJECT=project, URL=project.prefix + "status")
        globals()[f"RequestSigningTests_{project.id}"] = settings_override(
            type(f"RequestSigningTests_{project.id}", (RequestSigningTestsBase, APITestCase), dict(attrs)))
        globals()[f"EnrollmentTests_{project.id}"] = settings_override(
            type(f"EnrollmentTests_{project.id}", (EnrollmentTestsBase, TestCase), dict(attrs)))


_generate()
# the abstract bases must not be collected on their own
del RequestSigningTestsBase, EnrollmentTestsBase
