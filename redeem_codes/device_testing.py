"""Test helpers: enroll a software EC key as a device of a project and sign requests exactly the way the Android app does
(see device_auth/canonical.py)."""

import base64
import hashlib
import time
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from redeem_codes.device_auth.canonical import build_signing_message
from redeem_codes.models import Device


def make_device(project, status: str = "active"):
    """Create an active Device of `project` backed by a fresh software key. Returns (device, private_key)."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    spki = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    device = Device.objects.create(
        project=project.id,
        public_key_pem=pem,
        public_key_fingerprint=hashlib.sha256(spki).hexdigest(),
        status=status,
    )
    return device, private_key


def sign_headers(
    project,
    device,
    private_key,
    *,
    method: str,
    path: str,
    query_string: str = "",
    body: bytes = b"",
    nonce: str | None = None,
    timestamp: int | None = None,
    tamper: bool = False,
    scheme: str | None = None,
) -> dict:
    """Return the WSGI-style `HTTP_X_*` headers for a signed request to `project` (`scheme` overrides the signing prefix,
    to prove a signature made with another project's scheme never verifies)."""
    ts = str(int(time.time()) if timestamp is None else timestamp)
    nonce = nonce or uuid.uuid4().hex
    message = build_signing_message(
        scheme=scheme or project.scheme,
        method=method,
        path=path,
        query_string=query_string,
        device_id=str(device.id),
        timestamp=ts,
        nonce=nonce,
        body=body,
    )
    signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    if tamper:
        signature = signature[:-1] + bytes([signature[-1] ^ 0xFF])
    return {
        "HTTP_X_DEVICE_ID": str(device.id),
        "HTTP_X_TIMESTAMP": ts,
        "HTTP_X_NONCE": nonce,
        "HTTP_X_SIGNATURE": base64.b64encode(signature).decode(),
    }


class SignedClientMixin:
    """Mix into an APITestCase that defines `PROJECT`. Call `self.enroll_test_device()` in setUp."""

    PROJECT = None

    def enroll_test_device(self):
        self.device, self.device_key = make_device(self.PROJECT)

    def signed(self, method: str, url: str, *, body: bytes = b"", content_type=None, **sign_kw):
        path, _, query = url.partition("?")
        headers = sign_headers(
            self.PROJECT, self.device, self.device_key,
            method=method.upper(), path=path, query_string=query, body=body, **sign_kw,
        )
        call = getattr(self.client, method.lower())
        if method.upper() in ("POST", "PUT", "PATCH", "DELETE") and body:
            return call(url, data=body, content_type=content_type or "application/json",
                        secure=True, **headers)
        return call(url, secure=True, **headers)

    def get_auth(self, url: str, **kwargs):
        """Signed GET. Extra kwargs go to the client."""
        path, _, query = url.partition("?")
        headers = sign_headers(
            self.PROJECT, self.device, self.device_key, method="GET", path=path, query_string=query
        )
        return self.client.get(url, secure=True, **headers, **kwargs)
