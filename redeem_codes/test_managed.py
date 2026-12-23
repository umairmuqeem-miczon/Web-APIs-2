"""
Tests for TaskZone-managed redeem projects: the DB-backed project adapter, the
dynamic /api/promo/<slug>/ endpoints (same keystore auth + contract as static
projects), and the internal HMAC sync endpoint.
"""
import hashlib
import hmac
import json

from django.test import TestCase, override_settings
from rest_framework.test import APITestCase

import copy

from redeem_codes.device_testing import make_device, sign_headers
from redeem_codes.managed import ManagedProject, load_managed_project
from redeem_codes.models import ManagedRedeemProject, RedeemConfig
from redeem_codes.schema import expand_managed_promo_projects

SLUG = "ai-baby-generator-42"
KEY = "ABC00042"
SCHEME = "ABC42"
SECRET = "s3cr3t-sync"


def _make_managed(code="23456", enabled=True):
    ManagedRedeemProject.objects.create(project_key=KEY, slug=SLUG, scheme=SCHEME, name="AI Baby Generator")
    RedeemConfig.objects.create(project=KEY, code=code, enabled=enabled)
    return load_managed_project(SLUG)


class ManagedAdapterTests(TestCase):
    def test_unknown_slug_is_none(self):
        self.assertIsNone(load_managed_project("nope"))

    def test_inactive_is_none(self):
        ManagedRedeemProject.objects.create(project_key=KEY, slug=SLUG, scheme=SCHEME, active=False)
        self.assertIsNone(load_managed_project(SLUG))

    def test_adapter_shape(self):
        p = _make_managed()
        self.assertIsInstance(p, ManagedProject)
        self.assertEqual((p.id, p.slug, p.scheme), (KEY, SLUG, SCHEME))
        self.assertEqual(p.prefix, f"/api/promo/{SLUG}/")
        self.assertEqual(p.setting("DEVICE_AUTH", "DEF"), "DEF")  # no per-project settings


class ManagedRedeemFlowTests(APITestCase):
    def setUp(self):
        self.project = _make_managed(code="23456", enabled=True)
        self.device, self.key = make_device(self.project)

    def _signed(self, method, url, body=b""):
        path, _, query = url.partition("?")
        headers = sign_headers(self.project, self.device, self.key,
                               method=method.upper(), path=path, query_string=query, body=body)
        if method.upper() == "POST":
            return self.client.post(url, data=body, content_type="application/json", secure=True, **headers)
        return self.client.get(url, secure=True, **headers)

    def test_status_reports_enabled(self):
        r = self._signed("GET", f"/api/promo/{SLUG}/status")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["redeem_enabled"])

    def test_redeem_success(self):
        r = self._signed("POST", f"/api/promo/{SLUG}/redeem", json.dumps({"code": "23456"}).encode())
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["redeemed"])

    def test_redeem_wrong_code(self):
        r = self._signed("POST", f"/api/promo/{SLUG}/redeem", json.dumps({"code": "99999"}).encode())
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.json()["error"]["type"], "invalid_code")

    def test_unsigned_is_401(self):
        r = self.client.get(f"/api/promo/{SLUG}/status", secure=True)
        self.assertEqual(r.status_code, 401)

    def test_unknown_slug_is_404(self):
        r = self.client.post("/api/promo/no-such-project/redeem",
                             data=json.dumps({"code": "23456"}).encode(),
                             content_type="application/json", secure=True)
        self.assertEqual(r.status_code, 404)


class InternalUpsertTests(APITestCase):
    URL = "/api/_internal/promo/upsert"

    def _post(self, payload, secret):
        body = json.dumps(payload).encode()
        sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return self.client.post(self.URL, data=body, content_type="application/json",
                                secure=True, HTTP_X_SIGNATURE=sig)

    def _payload(self, **over):
        base = dict(project_key=KEY, slug=SLUG, scheme=SCHEME, name="AI Baby", code="23456", enabled=True)
        base.update(over)
        return base

    @override_settings(PROMO_SYNC_SECRET="")
    def test_disabled_without_secret(self):
        # With no secret configured the endpoint is disabled (503).
        self.assertEqual(self._post(self._payload(), SECRET).status_code, 503)

    @override_settings(PROMO_SYNC_SECRET=SECRET)
    def test_bad_signature_is_401(self):
        body = json.dumps(self._payload()).encode()
        r = self.client.post(self.URL, data=body, content_type="application/json",
                             secure=True, HTTP_X_SIGNATURE="deadbeef")
        self.assertEqual(r.status_code, 401)

    @override_settings(PROMO_SYNC_SECRET=SECRET)
    def test_valid_upsert_creates_and_updates(self):
        r = self._post(self._payload(), SECRET)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(ManagedRedeemProject.objects.filter(project_key=KEY, slug=SLUG, scheme=SCHEME).exists())
        cfg = RedeemConfig.objects.get(project=KEY)
        self.assertEqual(cfg.code, "23456")
        self.assertTrue(cfg.enabled)
        # idempotent update: new code + disabled
        r2 = self._post(self._payload(code="34567", enabled=False), SECRET)
        self.assertEqual(r2.status_code, 200)
        cfg.refresh_from_db()
        self.assertEqual(cfg.code, "34567")
        self.assertFalse(cfg.enabled)
        self.assertEqual(ManagedRedeemProject.objects.filter(project_key=KEY).count(), 1)

    @override_settings(PROMO_SYNC_SECRET=SECRET)
    def test_invalid_code_is_400(self):
        r = self._post(self._payload(code="10234"), SECRET)  # contains 0/1
        self.assertEqual(r.status_code, 400)


def _fake_schema():
    def op(opid):
        return {"operationId": opid, "tags": ["promo"],
                "parameters": [{"in": "path", "name": "slug", "schema": {"type": "string"}, "required": True}],
                "security": [{"ApiKeyAuth": []}], "responses": {"200": {"description": ""}}}
    return {"paths": {
        "/api/promo/{slug}/auth/challenge": {"post": op("promo_auth_challenge_create")},
        "/api/promo/{slug}/auth/enroll": {"post": op("promo_auth_enroll_create")},
        "/api/promo/{slug}/redeem": {"post": op("promo_redeem_create")},
        "/api/promo/{slug}/status": {"get": op("promo_status_retrieve")},
    }, "components": {}}


class ManagedSchemaHookTests(TestCase):
    def test_hook_expands_per_project_sections(self):
        ManagedRedeemProject.objects.create(project_key=KEY, slug=SLUG, scheme=SCHEME, name="AI Baby")
        result = expand_managed_promo_projects(_fake_schema(), None, None, True)
        paths = result["paths"]
        # generic templated paths gone; per-project concrete paths added
        self.assertNotIn("/api/promo/{slug}/redeem", paths)
        self.assertIn(f"/api/promo/{SLUG}/redeem", paths)
        redeem = paths[f"/api/promo/{SLUG}/redeem"]["post"]
        self.assertEqual(redeem["tags"], [KEY])                      # grouped under project_key
        self.assertEqual(redeem["security"], [{"DeviceSignature": []}])
        self.assertTrue(any(p["name"] == "X-Signature" for p in redeem["parameters"]))
        self.assertFalse(any(p.get("name") == "slug" for p in redeem["parameters"]))
        # enrollment stays unsigned
        self.assertEqual(paths[f"/api/promo/{SLUG}/auth/challenge"]["post"]["security"], [])
        # a tag entry exists for the project anchor (#/<project_key>)
        self.assertTrue(any(t.get("name") == KEY for t in result.get("tags", [])))

    def test_hook_is_noop_without_managed_projects(self):
        result = expand_managed_promo_projects(_fake_schema(), None, None, True)
        self.assertIn("/api/promo/{slug}/redeem", result["paths"])  # untouched
