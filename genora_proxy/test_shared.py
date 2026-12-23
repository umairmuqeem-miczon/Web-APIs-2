"""Tests of the helpers shared by every project: quota, sessions and signatures, IP limits, relays, HMAC and routing."""

import asyncio
import hashlib
import hmac
import json
import time
import uuid
from types import SimpleNamespace
from unittest.mock import Mock

from channels.testing import WebsocketCommunicator
from django.core.cache import cache
from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings

from core.abuse_guard import AbuseGuardMiddleware
from generic_apis.middleware import HMACAuthMiddleware
from genora_proxy import v2_security
from genora_proxy.models import DeviceUsage
from genora_proxy.v2_quota import release_v2_usage, reserve_v2_usage
from genora_proxy.v2_views import _ip_rate_limited
from genora_proxy.views import SecuredProxyAPIView, gemini_error_response, sse_response, upstream_json_response

LOCMEM = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "genora-shared-tests"}}
HMAC_PAIR = {"API_HMAC_KEY_ID": "test-key", "API_HMAC_SECRET": "test-secret"}


def hmac_header(secret="test-secret", nonce=None):
    signing = f"test-key:{int(time.time())}:{nonce or uuid.uuid4()}"
    return f"HMAC-SHA256 {signing}:{hmac.new(secret.encode(), signing.encode(), hashlib.sha256).hexdigest()}"


class QuotaTests(TestCase):
    def setUp(self):
        self.request = SimpleNamespace(v2_install_id="install-0001")

    def reserve(self, **kw):
        return reserve_v2_usage(self.request, "image", **{"limit": 2, "namespace": "tst:image", **kw})

    def test_cap_is_enforced_and_release_gives_one_back(self):
        self.assertIsNone(self.reserve())
        self.assertIsNone(self.reserve())
        self.assertEqual(self.reserve().status_code, 429)
        release_v2_usage(self.request, "image", namespace="tst:image")
        self.assertIsNone(self.reserve())

    def test_a_limit_is_mandatory(self):
        with self.assertRaises(TypeError):
            reserve_v2_usage(self.request, "image", namespace="tst:image")

    def test_namespaces_are_separate(self):
        self.assertEqual(self.reserve(limit=0).status_code, 429)
        self.assertIsNone(self.reserve(limit=1, namespace="other:image"))

    def test_missing_install_is_refused(self):
        self.request.v2_install_id = None
        self.assertEqual(self.reserve().status_code, 429)

    def test_release_never_goes_below_zero(self):
        self.assertIsNone(self.reserve())
        for _ in range(3):
            release_v2_usage(self.request, "image", namespace="tst:image")
        self.assertEqual(DeviceUsage.objects.get().image_count, 0)


@override_settings(CACHES=LOCMEM)
class SessionTests(SimpleTestCase):
    def setUp(self):
        cache.clear()
        self.session = v2_security.create_session("install-0001", "limited")

    def signed(self, *, body=b"{}", sent_body=None, nonce="nonce-0001"):
        ts = str(int(time.time()))
        text = "\n".join(["POST", "/ai/x", ts, nonce, hashlib.sha256(body).hexdigest()])
        signature = hmac.new(self.session["session_key"].encode(), text.encode(), hashlib.sha256).hexdigest()
        request = RequestFactory().post(
            "/ai/x", data=body if sent_body is None else sent_body, content_type="application/json",
            HTTP_X_SIG_TIMESTAMP=ts, HTTP_X_SIG_NONCE=nonce, HTTP_X_SIGNATURE=signature,
        )
        return v2_security.verify_request_signature(request, self.session["session_key"])

    def test_session_keeps_install_and_tier(self):
        record = v2_security.get_session(self.session["session_token"])
        self.assertEqual((record["install_id"], record["integrity_tier"]), ("install-0001", "limited"))

    def test_signature_is_accepted_once(self):
        self.assertTrue(self.signed())
        self.assertFalse(self.signed())

    def test_changed_body_is_refused(self):
        self.assertFalse(self.signed(sent_body=b'{"a":1}'))

    def test_revocation(self):
        token = self.session["session_token"]
        self.assertFalse(v2_security.is_revoked(token, "install-0001"))
        v2_security.revoke_install("install-0001")
        self.assertTrue(v2_security.is_revoked(token, "install-0001"))


@override_settings(CACHES=LOCMEM, GENORA_TRUSTED_PROXY_COUNT=0)
class IpLimitTests(SimpleTestCase):
    def test_a_forged_forwarded_header_does_not_reset_the_limit(self):
        cache.clear()
        hits = [_ip_rate_limited(RequestFactory().get("/", HTTP_X_FORWARDED_FOR=f"1.1.1.{n}"), "t", 2) for n in range(3)]
        self.assertEqual(hits, [False, False, True])


class RelayTests(SimpleTestCase):
    def upstream(self, status, body):
        return Mock(status_code=status, content=json.dumps(body).encode(), headers={}, url="https://upstream.test",
                    text="", json=Mock(return_value=body))

    def test_model_access_error_is_masked_and_others_are_relayed(self):
        masked = upstream_json_response(self.upstream(403, {"error": {
            "message": "Project `proj_x` does not have access to model `m`", "code": "model_not_found"}}))
        self.assertEqual(masked.status_code, 503)
        self.assertNotIn(b"proj_x", masked.content)
        self.assertEqual(upstream_json_response(self.upstream(429, {"error": {"code": "quota"}})).status_code, 429)

    def test_gemini_403_can_be_remapped(self):
        upstream = self.upstream(403, {"error": {"message": "denied"}})
        self.assertEqual(gemini_error_response(upstream).status_code, 403)
        self.assertEqual(gemini_error_response(upstream, remap_forbidden_to_unavailable=True).status_code, 503)

    def test_sse_chunks_are_relayed_in_order_and_upstream_is_closed(self):
        upstream = self.upstream(200, {})
        upstream.iter_content = Mock(return_value=iter([b"data: 1\n\n", b"data: 2\n\n"]))

        async def collect():
            return [chunk async for chunk in sse_response(upstream).streaming_content]

        self.assertEqual(b"".join(asyncio.run(collect())), b"data: 1\n\ndata: 2\n\n")
        upstream.close.assert_called()


class PingView(SecuredProxyAPIView):
    permission_classes = []

    def post(self, request):
        return HttpResponse("pong")


@override_settings(CACHES=LOCMEM, **HMAC_PAIR)
class HmacTests(SimpleTestCase):
    def setUp(self):
        cache.clear()

    def post(self, header):
        return PingView.as_view()(RequestFactory().post("/ai/ping", HTTP_AUTHORIZATION=header)).status_code

    def test_http_view_accepts_a_signature_once_and_refuses_a_wrong_one(self):
        header = hmac_header()
        self.assertEqual(self.post(header), 200)
        self.assertEqual(self.post(header), 401)
        self.assertEqual(self.post(hmac_header(secret="wrong")), 401)

    def test_websocket_without_a_valid_signature_is_closed(self):
        async def connect(headers):
            async def accept(scope, receive, send):
                await send({"type": "websocket.accept"})
            socket = WebsocketCommunicator(HMACAuthMiddleware(accept), "/ws/x/", headers=headers)
            connected, _ = await socket.connect()
            return connected

        self.assertFalse(asyncio.run(connect([])))
        self.assertTrue(asyncio.run(connect([(b"authorization", hmac_header().encode())])))


@override_settings(CACHES=LOCMEM, ABUSE_GUARD_MODE="enforce", ABUSE_GUARD_PER_MINUTE=1)
class AbuseGuardTests(SimpleTestCase):
    def test_only_ai_paths_are_throttled(self):
        cache.clear()
        guard = AbuseGuardMiddleware(lambda request: HttpResponse())
        hit = lambda path: guard(RequestFactory().post(path)).status_code
        self.assertEqual([hit("/ai/x"), hit("/ai/x")], [200, 429])
        self.assertEqual([hit("/ai/999/attest"), hit("/ai/999/attest")], [200, 200])
        self.assertEqual([hit("/admin/"), hit("/admin/")], [200, 200])


class RoutingTests(SimpleTestCase):
    def test_health_is_open_without_https_redirect(self):
        self.assertEqual(self.client.get("/api/health/").status_code, 200)
