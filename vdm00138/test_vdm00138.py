"""
Tests for VDM00138 (Video Downloader App - Mesh, Android): Play Integrity, POST /ai/138/attest and the Audius music routes
(vdm00138/vdm00138_*.py and tasks.py).

Covers the verdicts, attest, failing-device floor and admin config (same tests as LFT00258 in Web-APIs), the bearer and
signature layer, parameter validation, what is sent to Audius and what never leaves us, the shared 30-day and per-second
budget, the saved copy with its switch, the weekly refresh, the country lists (IP -> country -> songs of its artists) and the
lyrics lookup. Audius, LRCLIB and Google are always faked: no network.
"""

import gzip
import hashlib
import hmac
import json
import os
import socket
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone as dt_timezone
from io import StringIO
from itertools import cycle
from unittest import mock, skipUnless
from unittest.mock import MagicMock, Mock, patch

import requests
from celery.schedules import crontab
from django.conf import settings
from django.core.cache import cache
from django.core.management import CommandError, call_command
from django.db import DatabaseError, connection
from django.test import RequestFactory, TestCase, TransactionTestCase
from django.test.utils import override_settings
from django.utils import timezone
from drf_spectacular.generators import SchemaGenerator
from urllib3.exceptions import ReadTimeoutError

from backend_secrets import credentials, crypto, store

from . import tasks
from . import v2_security as v2
from . import vdm00138_audius as audius
from . import vdm00138_auth as auth
from . import vdm00138_budget as budget
from . import vdm00138_catalog as catalog
from . import vdm00138_config
from . import vdm00138_floor
from . import vdm00138_geo as geo
from . import vdm00138_lyrics as lyrics
from . import vdm00138_play_integrity as pi
from . import vdm00138_refresh as refresh
from .models import (
    VDM00138Artist, VDM00138DailyCalls, VDM00138PlayIntegrityConfig, VDM00138SavedAnswer, VDM00138Track,
)
from .vdm00138_attest_views import VDM00138AttestView
from .vdm00138_views import ROUTES

PACKAGE = "com.video.downloader.mesh.test"
RUN_KEY = "k-" + uuid.uuid4().hex   # a fresh fake key per test run: no key-like literal is committed
ATTEST = "/ai/138/attest"
SECRET_MARKER = "AUDIUS-INTERNAL-TEXT-7731"

BASE_SETTINGS = dict(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "vdm00138-tests"}},
    VDM00138_AUDIUS_API_KEY=RUN_KEY,
    VDM00138_PROXY_TIMEOUT_SECONDS=15,
    VDM00138_STORE_RESPONSES=False,
    VDM00138_FRESH_SECONDS=3600,
    VDM00138_GEOIP_DB_PATH="",
    VDM00138_USER_CALL_LIMIT=450000,
    VDM00138_TOTAL_CALL_LIMIT=495000,
    VDM00138_REFRESH_MAX_CALLS=9000,
    VDM00138_REFRESH_BATCH=10,
    VDM00138_AUDIUS_PER_SECOND=100000,
    VDM00138_DAILY_LIMIT=1000,
    VDM00138_PER_MINUTE_LIMIT=0,   # disabled except in the rate-limit test
    VDM00138_PACKAGE_NAME=PACKAGE,
    VDM00138_PLAY_INTEGRITY_CREDENTIALS_PATH="",  # hermetic: never load a key file or call Google
    VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="monitor",
    VDM00138_PLAY_INTEGRITY_TIMESTAMP_TOLERANCE_SECONDS=300,
    VDM00138_PLAY_INTEGRITY_ALLOW_BASIC=True,
    VDM00138_PLAY_INTEGRITY_REQUIRE_LICENSED=True,
    VDM00138_PLAY_INTEGRITY_FAIL_OPEN=False,
    VDM00138_PLAY_INTEGRITY_DAILY_DECODE_CEILING=9500,
    VDM00138_ACCESS_TOKEN_TTL_SECONDS=600,
    VDM00138_SESSION_MINT_IP_LIMIT=1000,
    VDM00138_REQUIRE_REQUEST_SIGNATURE=False,  # off for the unsigned functional tests
    VDM00138_INTEGRITY_UNAVAILABLE_STATUS=425,
    VDM00138_LIMITED_DAILY_REQUEST_LIMIT=1000,
    VDM00138_FLOOR_MINT_DAILY_PER_IP=200,
    GENORA_V2_SIG_TOLERANCE_SECONDS=300,
    GENORA_TRUSTED_PROXY_COUNT=0,
)


def _request_hash(install_id, nonce):
    return hashlib.sha256(f"{install_id}:{nonce}".encode()).hexdigest()


def _payload(install_id, nonce, *, package=PACKAGE, device=("MEETS_DEVICE_INTEGRITY",), app="PLAY_RECOGNIZED",
             licensing="LICENSED", ts_ms=None, request_hash=None):
    return {
        "requestDetails": {
            "requestPackageName": package,
            "requestHash": request_hash if request_hash is not None else _request_hash(install_id, nonce),
            "timestampMillis": str(ts_ms if ts_ms is not None else int(time.time() * 1000)),
        },
        "appIntegrity": {"appRecognitionVerdict": app},
        "deviceIntegrity": {"deviceRecognitionVerdict": list(device)},
        "accountDetails": {"appLicensingVerdict": licensing},
    }


def _sign_headers(session_key, method, path, query, *, ts=None, nonce=None):
    ts = ts if ts is not None else str(int(time.time()))
    nonce = nonce if nonce is not None else uuid.uuid4().hex
    signing = "\n".join([method.upper(), path, query, ts, nonce, hashlib.sha256(b"").hexdigest()])
    sig = hmac.new(session_key.encode(), signing.encode(), hashlib.sha256).hexdigest()
    return {"HTTP_X_SIG_TIMESTAMP": ts, "HTTP_X_SIG_NONCE": nonce, "HTTP_X_SIGNATURE": sig}


def _err(response):
    return json.loads(response.content)["error"]


def _store(values):
    return lambda name, project_key=None: values.get(name)


@override_settings(**BASE_SETTINGS)
class VerdictTests(TestCase):
    def setUp(self):
        cache.clear()
        self.h = _request_hash("i", "n")

    def test_good_device_is_allow_and_basic_is_limited_or_blocked_by_setting(self):
        self.assertEqual(pi.evaluate_verdict(_payload("i", "n"), self.h), (pi.Tier.ALLOW, "device_integrity"))
        basic = _payload("i", "n", device=("MEETS_BASIC_INTEGRITY",))
        self.assertEqual(pi.evaluate_verdict(basic, self.h), (pi.Tier.LIMITED, "basic_integrity"))
        with override_settings(VDM00138_PLAY_INTEGRITY_ALLOW_BASIC=False):
            self.assertEqual(pi.evaluate_verdict(basic, self.h), (pi.Tier.BLOCK, "basic_integrity_blocked"))

    def test_each_bad_signal_blocks_with_its_own_reason(self):
        cases = [
            (_payload("i", "n", package="com.other.app"), "package_mismatch"),
            (_payload("i", "n", request_hash="0" * 64), "request_hash_mismatch"),
            (_payload("i", "n", ts_ms=int(time.time() * 1000) - 3_600_000), "stale_timestamp"),
            (_payload("i", "n", app="UNRECOGNIZED_VERSION"), "unrecognized_app"),
            (_payload("i", "n", licensing="UNLICENSED"), "unlicensed"),
            (_payload("i", "n", device=()), "no_device_integrity"),
            ("not a dict", "malformed_payload"),
        ]
        for payload, reason in cases:
            self.assertEqual(pi.evaluate_verdict(payload, self.h), (pi.Tier.BLOCK, reason), reason)

    def test_off_never_calls_google_and_monitor_never_blocks(self):
        with override_settings(VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="off"), \
                patch.object(pi, "decode_integrity_token") as decode:
            self.assertEqual(pi.verify_integrity("tok", "i", "n")[0], pi.Tier.ALLOW)
            decode.assert_not_called()
        with patch.object(pi, "decode_integrity_token", return_value=_payload("i", "n", device=())):
            tier, detail = pi.verify_integrity("tok", "i", "n")
        self.assertEqual((tier, detail["would_tier"]), (pi.Tier.ALLOW, pi.Tier.BLOCK))

    def test_enforce_acts_on_the_verdict_and_a_missing_token_blocks(self):
        with override_settings(VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="enforce"):
            with patch.object(pi, "decode_integrity_token", return_value=_payload("i", "n", device=())):
                self.assertEqual(pi.verify_integrity("tok", "i", "n")[0], pi.Tier.BLOCK)
            with patch.object(pi, "decode_integrity_token", return_value=_payload("i", "n")):
                self.assertEqual(pi.verify_integrity("tok", "i", "n")[0], pi.Tier.ALLOW)
            self.assertEqual(pi.verify_integrity("", "i", "n"), (pi.Tier.BLOCK, {"reason": "missing_token"}))

    def test_a_google_failure_is_closed_in_enforce_open_with_the_flag_and_never_blocks_monitor(self):
        boom = patch.object(pi, "decode_integrity_token", side_effect=RuntimeError("google down"))
        with override_settings(VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="enforce"), boom:
            self.assertEqual(pi.verify_integrity("tok", "i", "n"), (pi.Tier.BLOCK, {"reason": "decode_error"}))
            with override_settings(VDM00138_PLAY_INTEGRITY_FAIL_OPEN=True):
                self.assertEqual(pi.verify_integrity("tok", "i", "n")[0], pi.Tier.ALLOW)
        with boom:
            self.assertEqual(pi.verify_integrity("tok", "i", "n")[0], pi.Tier.ALLOW)

    def test_the_daily_decode_ceiling_stops_calls_to_google(self):
        with override_settings(VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="enforce", VDM00138_PLAY_INTEGRITY_DAILY_DECODE_CEILING=2), \
                patch.object(pi, "decode_integrity_token", return_value=_payload("i", "n")) as decode:
            for _ in range(2):
                self.assertEqual(pi.verify_integrity("tok", "i", "n")[0], pi.Tier.ALLOW)
            self.assertEqual(pi.verify_integrity("tok", "i", "n"), (pi.Tier.BLOCK, {"reason": "decode_ceiling_reached"}))
            self.assertEqual(decode.call_count, 2)

    def test_the_decode_call_names_the_package_and_has_a_bounded_timeout(self):
        resp = Mock(status_code=200)
        resp.json.return_value = {"tokenPayloadExternal": {"ok": 1}}
        with patch.object(pi, "_access_token", return_value="g-token"), \
                patch("vdm00138.vdm00138_play_integrity.requests.post", return_value=resp) as post:
            self.assertEqual(pi.decode_integrity_token("client-token"), {"ok": 1})
        self.assertIn(f"/v1/{PACKAGE}:decodeIntegrityToken", post.call_args.args[0])
        self.assertEqual(post.call_args.kwargs["timeout"], (5, 10))
        self.assertEqual(post.call_args.kwargs["headers"]["Authorization"], "Bearer g-token")

    def test_the_package_name_comes_from_the_secrets_store_first_then_settings_and_never_from_the_client(self):
        with patch("backend_secrets.conf.get_secret", _store({"VDM00138_PACKAGE_NAME": "com.from.store"})):
            self.assertEqual(pi.package_name(), "com.from.store")
        self.assertEqual(pi.package_name(), PACKAGE)
        with override_settings(VDM00138_PACKAGE_NAME=""):
            self.assertEqual(pi.package_name(), "")


@override_settings(**BASE_SETTINGS)
class AttestEndpointTests(TestCase):
    def setUp(self):
        cache.clear()
        self.install, self.nonce = "install-attest-01", "nonce-attest-01"

    def _post(self, body):
        return self.client.post(ATTEST, data=json.dumps(body), content_type="application/json")

    def _body(self, **kw):
        return {"install_id": self.install, "nonce": self.nonce, "integrity_token": "tok", **kw}

    def test_monitor_mints_a_token_with_a_dummy_integrity_token(self):
        with patch.object(pi, "decode_integrity_token", return_value=_payload(self.install, self.nonce)):
            r = self._post(self._body())
        self.assertEqual(r.status_code, 200)
        data = json.loads(r.content)
        self.assertEqual((data["tier"], data["expires_in"]), ("allow", 600))
        self.assertTrue(data["access_token"] and data["session_key"])

    def test_bad_install_id_missing_nonce_non_json_and_non_object_are_400(self):
        self.assertEqual(self._post(self._body(install_id="x")).status_code, 400)
        self.assertEqual(self._post({"install_id": self.install}).status_code, 400)
        self.assertEqual(self.client.post(ATTEST, data="nope", content_type="application/json").status_code, 400)
        self.assertEqual(self.client.post(ATTEST, data="[1]", content_type="application/json").status_code, 400)

    def test_an_oversized_attest_body_is_413_and_nothing_is_decoded(self):
        with patch.object(pi, "decode_integrity_token") as decode:
            r = self._post(self._body(integrity_token="a" * 70_000))
        self.assertEqual(r.status_code, 413)
        decode.assert_not_called()

    def test_enforce_gives_an_emulator_the_floor_not_a_403_but_still_blocks_a_wrong_package(self):
        with override_settings(VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="enforce"):
            with patch.object(pi, "decode_integrity_token", return_value=_payload(self.install, self.nonce, device=())):
                r = self._post(self._body())
            self.assertEqual(r.status_code, 200)
            data = json.loads(r.content)
            self.assertEqual((data["tier"], data["reason"]), ("limited", "no_device_integrity"))
            self.assertTrue(data["access_token"] and data["session_key"])
            with patch.object(pi, "decode_integrity_token", return_value=_payload(self.install, "n2", package="com.other")):
                r = self._post(self._body(nonce="n2"))
            self.assertEqual(r.status_code, 403)
            err = _err(r)
            self.assertEqual((err["type"], err["retryable"], err["reason"]), ("integrity_failed", False, "package_mismatch"))

    def test_enforce_allows_a_good_device_and_rejects_a_replayed_nonce_before_decoding(self):
        with override_settings(VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="enforce"), \
                patch.object(pi, "decode_integrity_token", return_value=_payload(self.install, self.nonce)) as decode:
            self.assertEqual(self._post(self._body()).status_code, 200)
            r = self._post(self._body())
            self.assertEqual((r.status_code, _err(r)["type"]), (409, "replayed_nonce"))
            self.assertEqual(decode.call_count, 1)

    def test_a_google_outage_is_a_retryable_425_not_a_bad_device(self):
        with override_settings(VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE="enforce"), \
                patch.object(pi, "decode_integrity_token", side_effect=RuntimeError("down")):
            r = self._post(self._body())
        self.assertEqual(r.status_code, 425)
        self.assertEqual((_err(r)["type"], _err(r)["retryable"]), ("integrity_unavailable", True))

    def test_the_ip_rate_limit_is_429(self):
        with override_settings(VDM00138_SESSION_MINT_IP_LIMIT=2), \
                patch.object(pi, "decode_integrity_token", return_value=_payload(self.install, "x")):
            codes = [self._post(self._body(nonce=f"nonce-{i}")).status_code for i in range(3)]
        self.assertEqual(codes, [200, 200, 429])


@override_settings(**BASE_SETTINGS)
class FloorClassificationTests(TestCase):
    def setUp(self):
        cache.clear()
        self.h = _request_hash("i", "n")

    def test_a_virtual_device_is_limited_not_blocked_and_follows_the_basic_toggle(self):
        virtual = _payload("i", "n", device=("MEETS_VIRTUAL_INTEGRITY",))
        self.assertEqual(pi.evaluate_verdict(virtual, self.h), (pi.Tier.LIMITED, "virtual_integrity"))
        with override_settings(VDM00138_PLAY_INTEGRITY_ALLOW_BASIC=False):
            self.assertEqual(pi.evaluate_verdict(virtual, self.h), (pi.Tier.BLOCK, "basic_integrity_blocked"))

    def test_device_quality_failures_get_the_floor_and_authenticity_failures_do_not(self):
        for reason in ("no_device_integrity", "unlicensed", "unrecognized_app", "basic_integrity_blocked"):
            self.assertTrue(pi.is_device_quality_block(reason), reason)
        for reason in ("package_mismatch", "request_hash_mismatch", "missing_timestamp", "malformed_payload",
                       "missing_token", "decode_error", "stale_timestamp"):
            self.assertFalse(pi.is_device_quality_block(reason), reason)

    def test_could_not_verify_reasons_are_retryable_and_a_stale_token_is_one_of_them(self):
        for reason in ("decode_error", "decode_ceiling_reached", "stale_timestamp"):
            self.assertTrue(pi.is_unverifiable(reason), reason)
        for reason in ("no_device_integrity", "package_mismatch", "missing_timestamp"):
            self.assertFalse(pi.is_unverifiable(reason), reason)

    def test_google_fix_it_codes_only_for_reasons_a_dialog_can_fix(self):
        self.assertEqual(pi.remediation_for("unlicensed"), "GET_LICENSED")
        for reason in ("no_device_integrity", "basic_integrity", "basic_integrity_blocked"):
            self.assertEqual(pi.remediation_for(reason), "GET_INTEGRITY", reason)
        for reason in ("virtual_integrity", "unrecognized_app", "package_mismatch", "request_hash_mismatch",
                       "stale_timestamp", "decode_error", "", None):
            self.assertIsNone(pi.remediation_for(reason), reason)


@override_settings(**{**BASE_SETTINGS, "VDM00138_PLAY_INTEGRITY_ENFORCEMENT_MODE": "enforce"})
class FloorAttestTests(TestCase):
    """What the app gets at /ai/138/attest when the device fails the Google check."""

    def setUp(self):
        cache.clear()
        self.n = 0

    def _attest(self, install, device=(), **payload_kw):
        self.n += 1
        nonce = f"nonce-floor-{self.n}"
        with patch.object(pi, "decode_integrity_token", return_value=_payload(install, nonce, device=device, **payload_kw)):
            return self.client.post(ATTEST, data=json.dumps({"install_id": install, "nonce": nonce, "integrity_token": "tok"}),
                                    content_type="application/json")

    def test_an_uncertified_device_gets_the_limited_floor_with_the_reason_and_google_dialog_code(self):
        r = self._attest("install-floor-0001")
        self.assertEqual(r.status_code, 200, r.content)
        data = json.loads(r.content)
        self.assertEqual((data["tier"], data["reason"], data["remediation"]), ("limited", "no_device_integrity", "GET_INTEGRITY"))
        self.assertTrue(data["access_token"] and data["session_key"])

    def test_an_unlicensed_install_gets_get_licensed_an_unrecognised_build_gets_no_dialog(self):
        data = json.loads(self._attest("install-floor-0002", device=("MEETS_DEVICE_INTEGRITY",), licensing="UNLICENSED").content)
        self.assertEqual((data["tier"], data["reason"], data["remediation"]), ("limited", "unlicensed", "GET_LICENSED"))
        data = json.loads(self._attest("install-floor-0003", device=("MEETS_DEVICE_INTEGRITY",), app="UNRECOGNIZED_VERSION").content)
        self.assertEqual((data["tier"], data["reason"]), ("limited", "unrecognized_app"))
        self.assertNotIn("remediation", data)

    def test_basic_and_virtual_integrity_are_limited_with_the_reason(self):
        data = json.loads(self._attest("install-floor-0004", device=("MEETS_BASIC_INTEGRITY",)).content)
        self.assertEqual((data["tier"], data["reason"], data["remediation"]), ("limited", "basic_integrity", "GET_INTEGRITY"))
        data = json.loads(self._attest("install-floor-0005", device=("MEETS_VIRTUAL_INTEGRITY",)).content)
        self.assertEqual((data["tier"], data["reason"]), ("limited", "virtual_integrity"))
        self.assertNotIn("remediation", data)

    def test_a_passing_device_has_no_reason_and_no_dialog_code(self):
        data = json.loads(self._attest("install-floor-0006", device=("MEETS_DEVICE_INTEGRITY",)).content)
        self.assertEqual(data["tier"], "allow")
        self.assertNotIn("reason", data)
        self.assertNotIn("remediation", data)

    def test_tampering_is_still_a_403_and_never_carries_a_dialog_code(self):
        for kw, reason in (({"package": "com.other.app"}, "package_mismatch"), ({"request_hash": "0" * 64}, "request_hash_mismatch")):
            r = self._attest(f"install-floor-t-{reason[:4]}", device=("MEETS_DEVICE_INTEGRITY",), **kw)
            self.assertEqual(r.status_code, 403, reason)
            err = _err(r)
            self.assertEqual((err["type"], err["reason"], err["retryable"]), ("integrity_failed", reason, False))
            self.assertNotIn("remediation", err)

    def test_a_stale_token_and_a_google_failure_are_retryable_425_and_mint_nothing(self):
        r = self._attest("install-floor-0007", device=("MEETS_DEVICE_INTEGRITY",), ts_ms=int(time.time() * 1000) - 3_600_000)
        self.assertEqual((r.status_code, _err(r)["type"], _err(r)["reason"], _err(r)["retryable"]),
                         (425, "integrity_unavailable", "stale_timestamp", True))
        self.assertNotIn(b"access_token", r.content)
        with patch.object(pi, "decode_integrity_token", side_effect=RuntimeError("down")):
            r = self.client.post(ATTEST, data=json.dumps({"install_id": "install-floor-0008", "nonce": "nonce-x-1", "integrity_token": "t"}),
                                 content_type="application/json")
        self.assertEqual((r.status_code, _err(r)["reason"]), (425, "decode_error"))

    def test_the_retry_status_can_be_changed_from_settings(self):
        with override_settings(VDM00138_INTEGRITY_UNAVAILABLE_STATUS=499), \
                patch.object(pi, "decode_integrity_token", side_effect=RuntimeError("down")):
            r = self.client.post(ATTEST, data=json.dumps({"install_id": "install-floor-0009", "nonce": "nonce-x-2", "integrity_token": "t"}),
                                 content_type="application/json")
        self.assertEqual(r.status_code, 499)

    @override_settings(VDM00138_FLOOR_MINT_DAILY_PER_IP=1)
    def test_a_second_new_failing_device_from_one_network_is_429_floor_ip_cap_but_the_same_one_repeats(self):
        first = self._attest("install-floor-A001")
        self.assertEqual((first.status_code, json.loads(first.content)["tier"]), (200, "limited"))
        self.assertEqual(self._attest("install-floor-A001").status_code, 200)      # same id: counted once
        second = self._attest("install-floor-B002")
        self.assertEqual((second.status_code, _err(second)["type"]), (429, "floor_ip_cap"))
        self.assertNotIn(b"access_token", second.content)

    @override_settings(VDM00138_FLOOR_MINT_DAILY_PER_IP=0)
    def test_a_cap_of_zero_switches_the_per_ip_limit_off(self):
        for suffix in ("A001", "B002", "C003"):
            self.assertEqual(self._attest(f"install-floor-{suffix}").status_code, 200)

    @override_settings(VDM00138_FLOOR_MINT_DAILY_PER_IP=1)
    def test_the_per_ip_cap_does_not_apply_to_passing_devices(self):
        for suffix in ("A001", "B002", "C003"):
            r = self._attest(f"install-pass-{suffix}", device=("MEETS_DEVICE_INTEGRITY",))
            self.assertEqual((r.status_code, json.loads(r.content)["tier"]), (200, "allow"))

    def test_a_broken_cache_never_turns_the_per_ip_check_into_an_error(self):
        with override_settings(VDM00138_FLOOR_MINT_DAILY_PER_IP=1), \
                patch.object(vdm00138_floor.cache, "add", side_effect=RuntimeError("cache down")):
            self.assertTrue(vdm00138_floor.floor_ip_distinct_allowed(Mock(META={"REMOTE_ADDR": "1.2.3.4"}), "install-x-0001"))


@override_settings(**BASE_SETTINGS)
class AdminConfigTests(TestCase):
    """The admin row overrides the cfg() store, which overrides the settings default, field by field."""

    def setUp(self):
        cache.clear()

    def test_an_empty_row_falls_through_to_the_settings_defaults(self):
        with override_settings(VDM00138_LIMITED_DAILY_REQUEST_LIMIT=3):
            config = vdm00138_config.get_vdm00138_pi_config()
        self.assertEqual(config["limited_daily_request_limit"], 3)
        self.assertEqual((config["floor_mint_daily_per_ip"], config["integrity_unavailable_status"]), (200, 425))
        self.assertEqual(config["enforcement_mode"], "monitor")

    def test_a_row_overrides_what_it_sets_and_zero_is_a_real_value(self):
        VDM00138PlayIntegrityConfig.objects.create(
            limited_daily_request_limit=7, floor_mint_daily_per_ip=0,
            enforcement_mode="enforce", integrity_unavailable_status=499)
        config = vdm00138_config.get_vdm00138_pi_config()
        self.assertEqual(config["limited_daily_request_limit"], 7)
        self.assertEqual((config["floor_mint_daily_per_ip"], config["integrity_unavailable_status"]), (0, 499))
        self.assertEqual(pi.enforcement_mode(), "enforce")           # the admin flips enforcement, no redeploy

    def test_a_row_overrides_only_its_set_fields(self):
        VDM00138PlayIntegrityConfig.objects.create(floor_mint_daily_per_ip=42)
        with override_settings(VDM00138_LIMITED_DAILY_REQUEST_LIMIT=3):
            config = vdm00138_config.get_vdm00138_pi_config()
        self.assertEqual((config["floor_mint_daily_per_ip"], config["limited_daily_request_limit"]), (42, 3))

    def test_saving_clears_the_cache_so_an_edit_is_live(self):
        row = VDM00138PlayIntegrityConfig.objects.create(limited_daily_request_limit=5)
        self.assertEqual(vdm00138_config.get_vdm00138_pi_config()["limited_daily_request_limit"], 5)
        row.limited_daily_request_limit = 8
        row.save()
        self.assertEqual(vdm00138_config.get_vdm00138_pi_config()["limited_daily_request_limit"], 8)

    def test_there_is_only_ever_one_row(self):
        VDM00138PlayIntegrityConfig(limited_daily_request_limit=1).save()
        VDM00138PlayIntegrityConfig(limited_daily_request_limit=2).save()    # pk is forced to 1: this updates the row
        self.assertEqual(VDM00138PlayIntegrityConfig.objects.count(), 1)
        self.assertEqual(VDM00138PlayIntegrityConfig.objects.get().limited_daily_request_limit, 2)

    def test_the_store_beats_the_settings_default_and_the_row_beats_the_store(self):
        with patch("backend_secrets.conf.get_secret", _store({"VDM00138_LIMITED_DAILY_REQUEST_LIMIT": "11"})):
            self.assertEqual(vdm00138_config.get_vdm00138_pi_config()["limited_daily_request_limit"], 11)
            cache.clear()
            VDM00138PlayIntegrityConfig.objects.create(limited_daily_request_limit=4)
            self.assertEqual(vdm00138_config.get_vdm00138_pi_config()["limited_daily_request_limit"], 4)

    def test_a_broken_database_or_store_never_breaks_the_config_read(self):
        with patch.object(VDM00138PlayIntegrityConfig.objects, "filter", side_effect=RuntimeError("db down")):
            config = vdm00138_config.get_vdm00138_pi_config()
        self.assertIn("limited_daily_request_limit", config)
        cache.clear()
        with override_settings(VDM00138_LIMITED_DAILY_REQUEST_LIMIT="not-a-number"):
            self.assertEqual(vdm00138_config.get_vdm00138_pi_config()["limited_daily_request_limit"], 50)

    def test_the_config_is_cache_served_after_the_first_read(self):
        from django.test.utils import CaptureQueriesContext
        vdm00138_config.get_vdm00138_pi_config()
        with CaptureQueriesContext(connection) as queries:
            vdm00138_config.get_vdm00138_pi_config()
            vdm00138_config.get_vdm00138_pi_config()
        self.assertEqual(len(queries), 0)


class TokenRefreshTests(TestCase):
    """Real service_account.Credentials with a generated RSA key; only the HTTP transport is stubbed."""

    @staticmethod
    def _real_credentials():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from google.oauth2 import service_account
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
        info = {"type": "service_account", "client_email": "sa@proj.iam.gserviceaccount.com", "private_key": pem,
                "private_key_id": "k1", "token_uri": "https://oauth2.example/token", "project_id": "proj"}
        return service_account.Credentials.from_service_account_info(info, scopes=pi.PLAY_INTEGRITY_SCOPES)

    def test_the_real_refresh_is_bounded_runs_outside_the_lock_and_yields_a_token(self):
        seen = {}

        def fake_request(session, method, url, **kwargs):
            seen["timeout"] = kwargs.get("timeout")
            seen["locked"] = pi._credentials_lock.locked()
            resp = Mock(status_code=200, headers={"content-type": "application/json"})
            resp.content = json.dumps({"access_token": "real-flow-token", "expires_in": 3600}).encode()
            return resp

        with patch.object(pi, "_credentials", None), \
                patch.object(pi, "service_account_credentials", return_value=self._real_credentials()), \
                patch("requests.Session.request", fake_request):
            token = pi._access_token()
        self.assertEqual(token, "real-flow-token")
        self.assertEqual(seen["timeout"], (5, 10))
        self.assertFalse(seen["locked"])

    def test_the_bounded_transport_keeps_a_callers_own_timeout(self):
        self.assertEqual(pi._TOKEN_REFRESH_TIMEOUT, (5, 10))
        with patch.object(pi.GoogleAuthRequest, "__call__", return_value="response") as parent:
            pi._BoundedGoogleAuthRequest()("https://oauth2.example/token", method="POST")
            self.assertEqual(parent.call_args.kwargs["timeout"], (5, 10))
            pi._BoundedGoogleAuthRequest()("https://oauth2.example/token", method="POST", timeout=3)
            self.assertEqual(parent.call_args.kwargs["timeout"], 3)

    def test_a_failed_refresh_leaves_the_lock_free_and_caches_nothing(self):
        class Fake:
            valid = False
            token = None

            def refresh(self, request):
                raise RuntimeError("google token endpoint down")

        with patch.object(pi, "_credentials", None), patch.object(pi, "service_account_credentials", return_value=Fake()):
            with self.assertRaises(RuntimeError):
                pi._access_token()
            self.assertIsNone(pi._credentials)
        self.assertFalse(pi._credentials_lock.locked())

    def test_missing_credentials_is_a_clean_error(self):
        with patch.object(pi, "_credentials", None), patch.object(pi, "service_account_credentials", return_value=None):
            with self.assertRaises(RuntimeError):
                pi._access_token()


@override_settings(**BASE_SETTINGS)
class ConfigDeliveredByStoreTests(TestCase):
    """Production delivers the credential, package name and switches through the cfg() store: real store, real Google
    credential class, only the network is faked."""

    NAME = "VDM00138_PLAY_INTEGRITY_"

    def setUp(self):
        for clear in (cache.clear, credentials.reset_cache, store.invalidate_all):
            clear()
            self.addCleanup(clear)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(crypto.reset_key_cache)
        for patcher in (override_settings(SECRETS_DIR=folder.name, SECRET_STORE_KEYS=[crypto.generate_key()]), patch.object(pi, "_credentials", None)):
            patcher.__enter__()
            self.addCleanup(patcher.__exit__, None, None, None)
        crypto.reset_key_cache()
        self.put("VDM00138_PACKAGE_NAME", "com.from.the.store")
        self.put(self.NAME + "ENFORCEMENT_MODE", "enforce")

    def put(self, name, value):
        store.upsert_text("VDM00138", "production", name, value, is_live=True)
        cache.clear()

    def deliver_credential(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        info = {"type": "service_account", "client_email": "sa@p.iam.gserviceaccount.com", "private_key": pem,
                "token_uri": "https://oauth2.example/token"}
        # As TaskZone delivers it: the path as text plus the file's bytes.
        store.upsert_file("VDM00138", "production", "vdm.json", json.dumps(info).encode(), is_live=True)
        self.put(self.NAME + "CREDENTIALS_PATH", "/code/secrets/vdm.json")

    def attest(self, verdict=None, **payload):
        install, nonce, calls = "install-store-1", uuid.uuid4().hex, []

        def google(session, method, url, **kwargs):
            calls.append((url, (kwargs.get("headers") or {}).get("Authorization")))
            body = {"access_token": "google-token", "expires_in": 3600}
            if "playintegrity" in url:
                if verdict == "down":
                    raise requests.ConnectionError("down")
                body = {"tokenPayloadExternal": _payload(install, nonce, package="com.from.the.store", **payload)}
            response = requests.Response()
            response.status_code, response._content = 200, json.dumps(body).encode()
            response.headers["content-type"] = "application/json"
            return response

        with patch("requests.Session.request", google):
            r = self.client.post(ATTEST, content_type="application/json", data=json.dumps(
                {"install_id": install, "nonce": nonce, "integrity_token": "tok"}))
        return r, calls

    def test_a_genuine_phone_gets_in_and_the_stored_credential_and_package_are_used(self):
        self.deliver_credential()
        r, calls = self.attest()
        self.assertEqual((r.status_code, json.loads(r.content)["tier"]), (200, "allow"), r.content)
        self.assertIn("com.from.the.store", calls[-1][0])
        self.assertEqual(calls[-1][1], "Bearer google-token")

    def test_a_failing_phone_gets_the_limited_tier_and_a_tampered_request_is_403(self):
        self.deliver_credential()
        r, _ = self.attest(device=())
        self.assertEqual((r.status_code, json.loads(r.content)["tier"]), (200, "limited"))
        r, _ = self.attest(request_hash="0" * 64)
        self.assertEqual((r.status_code, _err(r)["type"]), (403, "integrity_failed"))

    def test_without_a_credential_nobody_gets_a_token(self):
        r, _ = self.attest()
        self.assertEqual((r.status_code, _err(r)["type"]), (425, "integrity_unavailable"))

    def test_the_text_false_really_means_false(self):
        self.deliver_credential()
        self.put(self.NAME + "FAIL_OPEN", "False")
        r, _ = self.attest("down")
        self.assertEqual(r.status_code, 425)
        self.put(self.NAME + "REQUIRE_LICENSED", "False")
        self.put(self.NAME + "ALLOW_BASIC", "False")
        self.assertEqual((pi._fail_open(), pi._require_licensed(), pi._allow_basic()), (False, False, False))
        self.put(self.NAME + "FAIL_OPEN", "True")
        self.assertTrue(pi._fail_open())

    def test_a_number_that_is_not_a_number_falls_back_and_login_still_works(self):
        self.deliver_credential()
        for name, read, default in (("TIMESTAMP_TOLERANCE_SECONDS", pi.timestamp_tolerance_seconds, 300),
                                    ("DAILY_DECODE_CEILING", pi._daily_decode_ceiling, 9500)):
            for value in ("", "5 min"):
                self.put(self.NAME + name, value)
                self.assertEqual(read(), default)
                self.assertEqual(self.attest()[0].status_code, 200)
            self.put(self.NAME + name, " 120 ")
            self.assertEqual(read(), 120)

    def test_a_mistyped_mode_keeps_protection_on(self):
        self.put(self.NAME + "ENFORCEMENT_MODE", "enforced")
        self.assertEqual(pi.enforcement_mode(), "enforce")


# ─── Bearer, signature and limits ─────────────────────────────────────────────

TRACK = {
    "id": "Zp6ZvE7", "title": "Song", "access": {"stream": True, "download": False},
    "stream": {"url": "https://node.example/tracks/cidstream/x?signature=s", "mirrors": []}, "download": None,
    "user": {"id": "O5lQz", "handle": "artist", "erc_wallet": "0xabc", "total_balance": "5", "follower_count": 7},
}
SAVED_TRACK = {
    "id": "Zp6ZvE7", "title": "Song", "access": {"stream": True, "download": False},
    "user": {"id": "O5lQz", "handle": "artist", "follower_count": 7},
}


def _audius(data=None, status=200, headers=None, raw=None):
    """A fake streamed requests.Response of the Audius API."""
    body = raw if raw is not None else json.dumps(
        {"data": [TRACK] if data is None else data} if status == 200 else {"code": status, "error": SECRET_MARKER}).encode()
    response = MagicMock(status_code=status, headers={"X-RateLimit-Limit-Month": "500000", **(headers or {})})
    response.__enter__.return_value = response
    response.raw.read1.side_effect = cycle([body, b""])
    return response


class _Mixin:
    """Fakes Audius and gives helpers to mint a bearer and call a music route."""

    install = "install-mesh-0001"

    def setUp(self):
        cache.clear()
        patcher = patch("vdm00138.vdm00138_audius.requests.get", side_effect=lambda *a, **k: _audius())
        self.audius = patcher.start()
        self.addCleanup(patcher.stop)

    def answer(self, *args, **kwargs):
        self.audius.side_effect = lambda *a, **k: _audius(*args, **kwargs)

    def call(self, path="tracks/trending", query="", *, install=None, tier="allow", token=None, **headers):
        token = token or auth.mint_access_token(install or self.install, tier)
        return self.client.get(f"/ai/138/{path}" + (f"?{query}" if query else ""),
                               HTTP_AUTHORIZATION=f"Bearer {token['access_token']}", **headers)

    def used(self):
        row = VDM00138DailyCalls.objects.filter(day=timezone.now().date()).first()
        return (row.user_calls, row.refresh_calls) if row else (0, 0)

    def spend(self, user=0, refresh=0, days_ago=0):
        day = timezone.now().date() - timedelta(days=days_ago)
        VDM00138DailyCalls.objects.update_or_create(day=day, defaults={"user_calls": user, "refresh_calls": refresh})
        cache.clear()


@override_settings(**{**BASE_SETTINGS, "VDM00138_REQUIRE_REQUEST_SIGNATURE": True})
class SigningTests(_Mixin, TestCase):
    def signed(self, token, sent_query="query=love", signed_query=None, key=None, **kw):
        headers = _sign_headers(key or token["session_key"], "GET", "/ai/138/tracks/search",
                                sent_query if signed_query is None else signed_query, **kw)
        return self.call("tracks/search", sent_query, token=token, **headers)

    def test_a_signed_request_passes_and_unsigned_wrong_key_changed_query_replay_and_stale_are_401(self):
        token = auth.mint_access_token(self.install, "allow")
        self.assertEqual(self.signed(token, nonce="nonce-0001").status_code, 200)
        self.assertEqual(self.audius.call_count, 1)
        refused = [
            self.call("tracks/search", "query=love", token=token),
            self.signed(token, key="0" * 64),
            self.signed(token, sent_query="query=hate", signed_query="query=love"),
            self.signed(token, nonce="nonce-0001"),
            self.signed(token, ts=str(int(time.time()) - 3600)),
        ]
        self.assertEqual([(r.status_code, _err(r)["type"]) for r in refused], [(401, "unauthorized")] * 5)
        self.assertEqual(self.audius.call_count, 1)


@override_settings(**BASE_SETTINGS)
class AccessTests(_Mixin, TestCase):
    def test_every_music_route_needs_a_bearer(self):
        for route, _name in ROUTES:
            r = self.client.get("/ai/138/" + route.replace("<str:target>", "Zp6ZvE7"))
            self.assertEqual(r.status_code, 401, route)
        self.audius.assert_not_called()

    def test_a_revoked_install_is_403(self):
        token = auth.mint_access_token(self.install, "allow")
        v2.revoke_install(self.install)
        self.assertEqual(self.call(token=token).status_code, 403)

    def test_only_get_is_accepted(self):
        token = auth.mint_access_token(self.install, "allow")
        r = self.client.post("/ai/138/tracks/trending", HTTP_AUTHORIZATION=f"Bearer {token['access_token']}")
        self.assertEqual(r.status_code, 405)

    @override_settings(VDM00138_PER_MINUTE_LIMIT=2)
    def test_the_per_minute_limit(self):
        self.assertEqual([self.call().status_code for _ in range(3)], [200, 200, 429])

    @override_settings(VDM00138_DAILY_LIMIT=2, VDM00138_LIMITED_DAILY_REQUEST_LIMIT=1)
    def test_the_daily_limit_follows_the_tier_and_is_per_install(self):
        self.assertEqual([self.call().status_code for _ in range(3)], [200, 200, 429])
        limited = [self.call(install="install-mesh-0002", tier="limited").status_code for _ in range(2)]
        self.assertEqual(limited, [200, 429])
        self.assertEqual(self.audius.call_count, 3)
        self.assertEqual(self.used(), (3, 0))          # a refused request does not touch the shared budget

    @override_settings(VDM00138_DAILY_LIMIT=1)
    def test_an_audius_failure_gives_the_unit_back_but_a_refusal_does_not(self):
        self.answer(status=500)
        self.assertEqual(self.call().status_code, 502)
        self.answer(status=404)
        self.assertEqual(self.call("tracks/AAAAA").status_code, 404)     # the unit was free again; now it is spent
        self.assertEqual(self.call("tracks/BBBBB").status_code, 429)


@override_settings(**BASE_SETTINGS)
class RetryAfterTests(_Mixin, TestCase):
    def test_the_minute_limit_says_60_seconds(self):
        with override_settings(VDM00138_PER_MINUTE_LIMIT=1):
            self.call()
            r = self.call()
        self.assertEqual((r.status_code, r["Retry-After"]), (429, "60"))

    def test_the_daily_limit_says_the_seconds_to_midnight_utc(self):
        with override_settings(VDM00138_DAILY_LIMIT=0), \
                patch("vdm00138.v2_quota.timezone.now", return_value=datetime(2026, 12, 24, 23, 0, 0, tzinfo=dt_timezone.utc)):
            r = self.call()
        self.assertEqual((r.status_code, r["Retry-After"]), (429, "3600"))


# ─── Requests to Audius ───────────────────────────────────────────────────────

@override_settings(**BASE_SETTINGS)
class ForwardingTests(_Mixin, TestCase):
    def sent(self):
        return self.audius.call_args

    def test_every_resource_has_a_route_and_calls_its_own_audius_path(self):
        self.assertEqual({name for _route, name in ROUTES}, set(audius.RESOURCES))
        required = {"query": "love", "genre": "Rock", "ids": "Zp6ZvE7"}
        for route, name in ROUTES:
            resource = audius.RESOURCES[name]
            query = "&".join(f"{p}={required[p]}" for p in resource.required)
            self.answer("https://node.example/x" if name == "track_stream" else None)
            r = self.call(route.replace("<str:target>", "Zp6ZvE7"), query)
            self.assertEqual(r.status_code, 200, route)
            self.assertEqual(self.sent().args[0], "https://api.audius.co/v1/" + resource.path.format(target="Zp6ZvE7"))

    def test_the_key_goes_in_the_header_only_with_a_timeout_and_no_redirects(self):
        self.call("tracks/search", "query=love&limit=5")
        kwargs = self.sent().kwargs
        self.assertEqual(kwargs["headers"]["Authorization"], f"Bearer {RUN_KEY}")
        self.assertEqual((kwargs["timeout"].connect_timeout, kwargs["timeout"].total), (5, 15))
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["params"], [("limit", "5"), ("query", "love")])

    def test_ids_are_sent_as_repeated_id_and_the_stream_route_asks_for_json(self):
        self.call("tracks", "ids=bbb,aaa,bbb")
        self.assertEqual(self.sent().kwargs["params"], [("id", "aaa"), ("id", "bbb")])
        self.answer("https://node.example/x")
        r = self.call("tracks/Zp6ZvE7/stream")
        self.assertEqual(self.sent().kwargs["params"], [("no_redirect", "true")])
        self.assertEqual(json.loads(r.content)["data"], "https://node.example/x")

    def test_bad_parameters_are_400_and_never_reach_audius(self):
        bad = [
            ("tracks/trending", "user_id=O5lQz"), ("tracks/trending", "api_key=x"), ("tracks/trending", "limit=0"),
            ("tracks/trending", "limit=101"), ("tracks/trending", "limit=ten"), ("tracks/trending", "offset=-1"),
            ("tracks/trending", "time=today"), ("tracks/trending", "limit=1&limit=2"), ("tracks/search", ""),
            ("tracks/search", "query="), ("tracks/search", "query=" + "a" * 51), ("tracks/search", "query=a%00b"),
            ("tracks", ""), ("tracks", "ids=a,,b"), ("tracks", "ids=" + ",".join(f"a{i}" for i in range(51))),
            ("tracks/..", ""), ("tracks/a%2Fb", ""), ("tracks/a%3Fuser_id=1", ""), ("artists/handle/a%20b", ""),
            ("artists/handle/.", ""), ("artists/handle/..", ""), ("artists/handle/%2E%2E", ""),
        ]
        for path, query in bad:
            self.assertIn(self.call(path, query).status_code, (400, 404), (path, query))
        self.audius.assert_not_called()

    def test_wallets_never_reach_the_app_and_a_live_answer_keeps_its_stream_link(self):
        r = self.call()
        body = json.loads(r.content)
        self.assertEqual(body["stale"], False)
        self.assertEqual(body["data"][0]["user"], SAVED_TRACK["user"])
        self.assertEqual(body["data"][0]["stream"], TRACK["stream"])

    def test_audius_errors_are_mapped_and_nothing_of_audius_or_the_key_leaks(self):
        cases = [
            (dict(status=404), "tracks/Aa1", 404, "not_found"), (dict(status=400), "tracks/Aa2", 400, "invalid_request"),
            (dict(status=403), "tracks/Aa3/stream", 404, "not_streamable"), (dict(status=403), "tracks/Aa4", 502, "upstream_unavailable"),
            (dict(status=500), "tracks/Aa5", 502, "upstream_unavailable"), (dict(raw=b"<html>"), "tracks/Aa6", 502, "upstream_unavailable"),
            (dict(raw=b"[]"), "tracks/Aa7", 502, "upstream_unavailable"), (dict(status=302), "tracks/Aa8", 502, "upstream_unavailable"),
        ]
        for fake, path, status, kind in cases:
            self.answer(**fake)
            with self.assertNoLogs("vdm00138", "ERROR"):
                r = self.call(path)
            self.assertEqual((r.status_code, _err(r)["type"]), (status, kind), path)
            self.assertNotIn(SECRET_MARKER.encode(), r.content)

    def test_network_failures_hide_the_url_and_a_timeout_is_504(self):
        for error, status in ((requests.Timeout("slow"), 504), (requests.ConnectionError(f"https://x/?k={RUN_KEY}"), 502)):
            self.audius.side_effect = error
            with self.assertLogs("vdm00138.vdm00138_views", "WARNING") as logs:
                self.assertEqual(self.call().status_code, status)
            self.assertNotIn(RUN_KEY, "".join(logs.output))

    def test_an_oversized_answer_is_cut_off(self):
        with patch.object(audius, "MAX_BODY_BYTES", 10):
            self.assertEqual(self.call().status_code, 502)

    def test_without_a_key_nothing_is_called(self):
        with override_settings(VDM00138_AUDIUS_API_KEY=""):
            self.assertEqual(self.call().status_code, 502)
        self.audius.assert_not_called()

    def test_a_refusal_is_remembered_for_that_request_only(self):
        self.answer(status=404)
        self.assertEqual([self.call("tracks/AAAAA").status_code for _ in range(3)], [404, 404, 404])
        self.assertEqual(self.audius.call_count, 1)
        self.answer()
        self.assertEqual(self.call("tracks/BBBBB").status_code, 200)

    def test_an_unrecognised_key_is_logged_once(self):
        self.audius.side_effect = lambda *a, **k: MagicMock(**{
            "__enter__.return_value": MagicMock(status_code=200, headers={}, **{"raw.read1.side_effect": cycle([b'{"data": []}', b""])})})
        with self.assertLogs("vdm00138.vdm00138_audius", "WARNING") as logs:
            self.call(), self.call()
        self.assertEqual(len(logs.output), 1)


# ─── The shared Audius budget ─────────────────────────────────────────────────

@override_settings(**{**BASE_SETTINGS, "VDM00138_USER_CALL_LIMIT": 10, "VDM00138_TOTAL_CALL_LIMIT": 15})
class BudgetTests(_Mixin, TestCase):
    def test_users_stop_at_their_limit_and_the_refresh_at_the_total(self):
        self.assertEqual([budget.reserve(budget.USER) for _ in range(11)], [True] * 10 + [False])
        self.assertTrue(budget.available(budget.REFRESH))
        self.assertEqual([budget.reserve(budget.REFRESH) for _ in range(6)], [True] * 5 + [False])
        self.assertFalse(budget.available(budget.REFRESH))
        self.assertEqual(self.used(), (10, 5))

    def test_the_window_is_the_last_30_days_not_the_calendar_month(self):
        self.spend(user=10, days_ago=30)
        self.assertFalse(budget.reserve(budget.USER))
        VDM00138DailyCalls.objects.all().delete()
        self.spend(user=10, days_ago=31)
        self.assertTrue(budget.reserve(budget.USER))

    def test_a_used_up_budget_is_a_503_with_retry_after_and_no_call(self):
        self.spend(user=10)
        r = self.call()
        self.assertEqual((r.status_code, _err(r)["type"], r["Retry-After"]), (503, "upstream_unavailable", "3600"))
        self.audius.assert_not_called()

    def test_an_unreadable_counter_means_no_budget(self):
        with patch.object(budget, "_previous_days", side_effect=DatabaseError("down")):
            self.assertFalse(budget.reserve(budget.USER))
            self.assertFalse(budget.available(budget.REFRESH))

    def test_a_429_pauses_calls_and_longer_when_the_30_day_limit_is_used_up(self):
        self.answer(status=429, headers={"X-RateLimit-Remaining-Month": "0"})
        r = self.call()
        self.assertEqual((r.status_code, r["Retry-After"]), (503, "300"))
        self.assertEqual(self.call("tracks/latest").status_code, 503)
        self.assertEqual(self.audius.call_count, 1)

    @override_settings(VDM00138_AUDIUS_PER_SECOND=4)
    def test_the_per_second_limit_and_the_smaller_share_of_the_refresh(self):
        with patch.object(budget.time, "time", return_value=1000.5):
            self.assertEqual([budget.take_slot(share=0.5, wait=0) for _ in range(3)], [True, True, False])
            self.assertEqual([budget.take_slot(wait=0) for _ in range(3)], [True, True, False])
        with patch.object(budget.time, "time", return_value=1001.25):     # 75% of the last second still counts
            self.assertEqual([budget.take_slot(wait=0) for _ in range(2)], [True, False])


class BudgetConcurrencyTests(TransactionTestCase):
    @override_settings(**{**BASE_SETTINGS, "VDM00138_USER_CALL_LIMIT": 5})
    @skipUnless(connection.vendor == "postgresql", "SQLite in memory has one connection: run on Postgres")
    def test_parallel_calls_never_pass_the_limit(self):
        cache.clear()

        def one(_):
            try:
                return budget.reserve(budget.USER)
            finally:
                connection.close()
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(one, range(24)))
        self.assertEqual(results.count(True), 5)


# ─── Saved copy ───────────────────────────────────────────────────────────────

@override_settings(**BASE_SETTINGS)
class StorageOffTests(_Mixin, TestCase):
    def test_nothing_is_kept_and_nothing_old_is_served(self):
        self.assertEqual([self.call().status_code for _ in range(2)], [200, 200])
        self.assertEqual((self.audius.call_count, VDM00138SavedAnswer.objects.count()), (2, 0))
        audius.save(audius.Query("tracks_trending"), [TRACK])
        self.answer(status=500)
        self.assertEqual(self.call().status_code, 502)

    def test_the_refresh_does_nothing(self):
        self.assertEqual(refresh.run_batch(), (refresh.OFF, 0))
        self.assertEqual(VDM00138SavedAnswer.objects.count(), 0)
        self.audius.assert_not_called()


@override_settings(**{**BASE_SETTINGS, "VDM00138_STORE_RESPONSES": True})
class SavedCopyTests(_Mixin, TestCase):
    def age(self, seconds):
        VDM00138SavedAnswer.objects.update(fetched_at=timezone.now() - timedelta(seconds=seconds))

    def body(self, *args, **kwargs):
        r = self.call(*args, **kwargs)
        self.assertEqual(r.status_code, 200, r.content)
        return json.loads(r.content)

    @override_settings(VDM00138_DAILY_LIMIT=1)
    def test_a_recent_answer_is_reused_free_of_charge_without_links_or_wallets(self):
        self.assertIn("stream", self.body()["data"][0])
        again = self.body()
        self.assertEqual((again["data"], again["stale"]), ([SAVED_TRACK], False))
        self.assertEqual((self.audius.call_count, self.used()), (1, (1, 0)))
        self.assertNotIn("signature", json.dumps(VDM00138SavedAnswer.objects.get().payload))

    def test_after_an_hour_audius_is_asked_again_and_the_copy_is_replaced(self):
        self.body()
        self.age(3601)
        self.answer([{"id": "new"}])
        self.assertEqual(self.body()["data"], [{"id": "new"}])
        row = VDM00138SavedAnswer.objects.get()
        self.assertEqual((row.payload, row.hits), ([{"id": "new"}], 2))

    def test_the_old_copy_is_served_as_stale_when_the_budget_is_used_up_or_audius_fails(self):
        self.body()
        self.age(90000)
        with override_settings(VDM00138_USER_CALL_LIMIT=1):
            old = self.body()
        self.assertEqual((old["stale"], old["data"], self.audius.call_count), (True, [SAVED_TRACK], 1))
        self.assertLess(old["as_of"], timezone.now().strftime("%Y-%m-%d"))
        self.answer(status=500)
        self.assertTrue(self.body()["stale"])

    def test_a_request_never_saved_is_a_503_after_the_limit(self):
        self.body()
        with override_settings(VDM00138_USER_CALL_LIMIT=1):
            self.assertEqual(self.call("tracks/latest").status_code, 503)

    def test_different_parameters_are_different_answers_and_their_order_is_not(self):
        for query in ("limit=5&offset=1", "offset=1&limit=5", "limit=6&offset=1", ""):
            self.body(query=query)
        self.assertEqual((self.audius.call_count, VDM00138SavedAnswer.objects.count()), (3, 3))

    def test_a_stream_link_is_never_saved_or_reused(self):
        self.answer("https://node.example/x?signature=s")
        self.body("tracks/Zp6ZvE7/stream"), self.body("tracks/Zp6ZvE7/stream")
        self.assertEqual((self.audius.call_count, VDM00138SavedAnswer.objects.count()), (2, 0))

    def test_a_refused_or_failed_answer_is_not_saved(self):
        for status in (404, 400, 500):
            self.answer(status=status)
            self.call(f"tracks/A{status}")
        self.assertEqual(VDM00138SavedAnswer.objects.count(), 0)

    def test_an_answer_too_big_is_served_but_not_saved(self):
        with patch.object(audius, "MAX_SAVED_BYTES", 10):
            self.body()
        self.assertEqual(VDM00138SavedAnswer.objects.count(), 0)

    def test_a_full_table_drops_the_answers_nobody_asked_for_the_longest_and_keeps_saving(self):
        now = timezone.now()
        VDM00138SavedAnswer.objects.bulk_create(
            VDM00138SavedAnswer(cache_key=name, resource="track", target=name, payload={}, pinned=name == "fixed",
                                fetched_at=now, checked_at=now - timedelta(days=days))
            for name, days in (("fixed", 90), ("oldest", 60), ("older", 50), ("recent", 1)))
        with patch.object(audius, "MAX_SAVED_ROWS", 4), patch.object(audius, "DROP_ROWS", 2):
            self.body("tracks/latest")
            self.assertEqual(set(VDM00138SavedAnswer.objects.values_list("target", flat=True)), {"fixed", "recent", ""})
            with self.assertNumQueries(3):                  # not full: the count, the update that finds nothing, the insert
                audius.save(audius.Query("track", "next"), {})
            with self.assertNumQueries(2):                  # the count is reused
                cache.set(audius.CACHE_PREFIX + "rows", 0)
                audius.save(audius.Query("track", "last"), {})

    def test_waiters_do_not_queue_behind_each_other_when_the_answer_cannot_be_saved(self):
        query = audius.Query("tracks_trending")
        cache.add(audius.CACHE_PREFIX + "lock:" + query.key, 1, timeout=60)      # the next caller already has the lock
        with patch.object(audius, "MAX_SAVED_BYTES", 10):
            audius._live_and_save(query, lambda: [TRACK])
            started = time.monotonic()
            self.assertFalse(self.body()["stale"])
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(self.audius.call_count, 1)

    def test_a_broken_table_never_breaks_a_live_answer(self):
        with patch.object(VDM00138SavedAnswer.objects, "filter", side_effect=DatabaseError("down")):
            self.assertFalse(self.body()["stale"])

    def test_a_waiter_gets_the_owners_answer_failure_or_the_old_copy_without_a_second_call(self):
        query = audius.Query("tracks_trending")
        cache.add(audius.CACHE_PREFIX + "lock:" + query.key, 1, timeout=60)      # somebody else is asking Audius
        cache.set(audius.CACHE_PREFIX + "failed:" + query.key,
                  {"message": "down", "timeout": True, "retry_after": 30, "budget_used": False}, 5)
        self.assertEqual(self.call().status_code, 504)
        cache.delete(audius.CACHE_PREFIX + "failed:" + query.key)
        audius.save(query, [TRACK])
        self.assertFalse(self.body()["stale"])
        self.age(90000)
        with patch.object(audius, "FALLBACK_GRACE_SECONDS", 0.2):
            self.assertTrue(self.body()["stale"])
        self.audius.assert_not_called()


# ─── Weekly refresh ───────────────────────────────────────────────────────────

@override_settings(**{**BASE_SETTINGS, "VDM00138_STORE_RESPONSES": True, "VDM00138_REFRESH_BATCH": 3,
                      "VDM00138_AUDIUS_PER_SECOND": 100000})
class RefreshTests(_Mixin, TestCase):
    def setUp(self):
        super().setUp()
        fixed = patch.object(audius, "FIXED_LIST", (("tracks_trending", ()),))
        fixed.start()
        self.addCleanup(fixed.stop)

    def saved(self, target, hits=0, days_old=30):
        audius.save(audius.Query("track", target), {"id": "old"}, asked=hits)
        VDM00138SavedAnswer.objects.filter(target=target).update(checked_at=timezone.now() - timedelta(days=days_old))

    def asked(self):
        return [call.args[0].removeprefix(audius.BASE_URL) for call in self.audius.call_args_list]

    def run_all(self):
        outcome, done = refresh.run_batch()
        while outcome == refresh.MORE:
            outcome, done = refresh.run_batch(done)
        return outcome, done

    def test_the_week_starts_on_sunday_3_utc_like_the_schedule(self):
        at = lambda *a: datetime(*a, tzinfo=dt_timezone.utc)
        self.assertEqual(refresh.week_start(at(2026, 12, 23, 10)), at(2026, 12, 20, 3))
        self.assertEqual(refresh.week_start(at(2026, 12, 20, 2, 59)), at(2026, 12, 13, 3))
        self.assertEqual(refresh.week_start(at(2026, 12, 20, 3)), at(2026, 12, 20, 3))
        entry = settings.CELERY_BEAT_SCHEDULE["refresh-vdm00138-answers"]
        self.assertEqual(entry["schedule"], crontab(hour=refresh.REFRESH_HOUR, minute=0, day_of_week=0))
        self.assertEqual(entry["task"], tasks.refresh_vdm00138_answers.name)

    def test_the_fixed_list_goes_first_then_the_most_asked_and_a_second_run_does_nothing(self):
        for target, hits in (("low", 1), ("high", 9), ("mid", 5)):
            self.saved(target, hits)
        self.assertEqual(self.run_all(), (refresh.DONE, 4))
        self.assertEqual(self.asked(), ["tracks/trending", "tracks/high", "tracks/mid", "tracks/low"])
        self.assertEqual(self.used(), (0, 4))
        self.assertEqual(VDM00138SavedAnswer.objects.get(target="high").hits, 9)
        self.assertEqual(self.run_all(), (refresh.DONE, 0))

    def test_an_unexpected_error_on_one_item_does_not_end_the_run(self):
        self.saved("broken", hits=9)
        self.saved("good", hits=1)
        real = audius.save

        def save(query, data, asked=1):
            if query.target == "broken":
                raise ValueError("surprise")
            real(query, data, asked)

        with patch.object(audius, "save", save), self.assertLogs("vdm00138.vdm00138_refresh", "ERROR"):
            self.assertEqual(self.run_all(), (refresh.DONE, 3))
        self.assertIn("tracks/good", self.asked())
        self.assertGreater(VDM00138SavedAnswer.objects.get(target="good").checked_at, refresh.week_start())
        self.assertEqual(VDM00138SavedAnswer.objects.get(target="broken").payload, {"id": "old"})

    def test_an_answer_a_user_got_this_week_is_not_bought_again(self):
        self.saved("fresh", days_old=0)
        with patch.object(refresh, "week_start", return_value=timezone.now() - timedelta(days=2)):
            self.run_all()
        self.assertEqual(self.asked(), ["tracks/trending"])

    def test_nothing_is_called_when_the_limit_is_already_reached(self):
        self.saved("a")
        self.spend(user=495000)
        with patch.object(refresh, "_run_locked") as work:           # checked first: no list, no lock, no query
            self.assertEqual(refresh.run_batch(), (refresh.LIMIT_REACHED, 0))
        work.assert_not_called()
        self.audius.assert_not_called()

    def test_the_limit_is_checked_again_inside_a_batch_and_the_rest_stays_due(self):
        for target in "abcd":
            self.saved(target)
        self.spend(user=494998)
        self.assertEqual(self.run_all(), (refresh.LIMIT_REACHED, 2))
        self.assertEqual(self.audius.call_count, 2)
        self.spend(user=0)
        self.assertEqual(self.run_all(), (refresh.DONE, 3))       # continues with the three that were left

    @override_settings(VDM00138_REFRESH_MAX_CALLS=2)
    def test_one_run_never_makes_more_than_its_maximum(self):
        for target in "abcd":
            self.saved(target)
        self.assertEqual(self.run_all(), (refresh.CAPPED, 2))

    def test_one_bad_item_keeps_its_copy_a_removed_one_is_deleted_and_the_others_go_on(self):
        for target in ("bad", "gone", "good"):
            self.saved(target)
        fakes = {"bad": dict(status=500), "gone": dict(status=404)}
        self.audius.side_effect = lambda url, **k: _audius(**fakes.get(url.rsplit("/", 1)[1], {"data": {"id": "new"}}))
        self.assertEqual(self.run_all(), (refresh.DONE, 4))
        self.assertEqual(dict(VDM00138SavedAnswer.objects.filter(resource="track").values_list("target", "payload")),
                         {"bad": {"id": "old"}, "good": {"id": "new"}})

    def test_a_refused_fixed_list_item_keeps_its_copy_and_does_not_block_the_rest(self):
        audius.save(audius.Query("tracks_trending"), {"id": "old"}, asked=0)
        VDM00138SavedAnswer.objects.update(checked_at=timezone.now() - timedelta(days=30))
        self.saved("good")
        self.audius.side_effect = lambda url, **k: _audius(status=400) if "trending" in url else _audius()
        with override_settings(VDM00138_REFRESH_BATCH=1):
            self.assertEqual(self.run_all(), (refresh.DONE, 2))
        self.assertEqual(VDM00138SavedAnswer.objects.get(resource="tracks_trending").payload, {"id": "old"})

    def test_when_audius_is_down_the_run_stops_and_everything_stays_due(self):
        for target in "abcd":
            self.saved(target)
        self.answer(status=500)
        self.assertEqual(self.run_all(), (refresh.UNAVAILABLE, 3))
        self.answer()
        self.assertEqual(self.run_all(), (refresh.DONE, 5))

    def test_an_answer_that_cannot_be_saved_does_not_loop_for_ever(self):
        self.saved("a")
        with patch.object(audius, "MAX_SAVED_BYTES", 1):
            self.assertEqual(self.run_all(), (refresh.DONE, 2))

    def test_a_finished_run_drops_old_answers_in_short_deletes_and_never_asks_audius_for_lyrics(self):
        now = timezone.now()
        VDM00138SavedAnswer.objects.bulk_create(
            VDM00138SavedAnswer(cache_key=f"{name}{n}", resource=audius.LYRICS, target=name, payload={}, pinned=name == "fixed",
                                fetched_at=now, checked_at=now - timedelta(days=days))
            for name, days in (("old", 31), ("kept", 29), ("fixed", 31)) for n in range(5))
        with patch.object(audius, "DROP_ROWS", 2):
            self.assertEqual(self.run_all(), (refresh.DONE, 1))
        self.assertEqual(self.asked(), ["tracks/trending"])
        self.assertEqual(set(VDM00138SavedAnswer.objects.values_list("target", flat=True)), {"kept", "fixed", ""})

    def test_a_stuck_batch_is_interrupted_before_its_lock_expires(self):
        task = tasks.refresh_vdm00138_answers
        self.assertLess(task.soft_time_limit, task.time_limit)
        self.assertLessEqual(task.time_limit, refresh.LOCK_SECONDS)

    def test_two_batches_never_run_at_once(self):
        cache.add(refresh.LOCK_KEY, 1, timeout=60)
        self.assertEqual(refresh.run_batch(), (refresh.BUSY, 0))
        self.audius.assert_not_called()

    def test_the_real_fixed_list_is_valid_and_matches_what_the_app_asks_for(self):
        from urllib.parse import urlencode

        from django.http import QueryDict
        self.doCleanups()
        for name, params in audius.FIXED_LIST:
            self.assertEqual(audius.parse(name, "", QueryDict(urlencode(params))), audius.Query(name, params=params))

    def test_the_task_queues_the_next_batch_and_retries_an_outage_only_a_few_times(self):
        cases = [
            ((refresh.MORE, 3), 0, [mock.call(kwargs={"done": 3})]),
            ((refresh.UNAVAILABLE, 3), 1, [mock.call(kwargs={"done": 3, "attempt": 2}, countdown=600)]),
            ((refresh.UNAVAILABLE, 3), 4, []), ((refresh.LIMIT_REACHED, 3), 0, []), ((refresh.DONE, 3), 0, []),
        ]
        for outcome, attempt, expected in cases:
            with patch.object(refresh, "run_batch", return_value=outcome), \
                    patch.object(tasks.refresh_vdm00138_answers, "apply_async") as queue:
                tasks.refresh_vdm00138_answers(done=0, attempt=attempt)
            self.assertEqual(queue.call_args_list, expected, outcome)

    def test_the_command_runs_every_batch(self):
        for target in "abcd":
            self.saved(target)
        out = StringIO()
        call_command("refresh_vdm00138_answers", stdout=out)
        self.assertEqual(out.getvalue().strip(), "done after 5 Audius calls")


# ─── Hostile and malformed requests (QA, 2026-12-23) ──────────────────────────

@override_settings(**BASE_SETTINGS)
class HostileRequestTests(_Mixin, TestCase):
    def refused(self, response, status, kind):
        self.assertEqual((response.status_code, _err(response)["type"]), (status, kind), response.content[:200])

    @override_settings(VDM00138_REQUIRE_REQUEST_SIGNATURE=True)
    def test_a_non_ascii_signature_is_401_not_500(self):
        token = auth.mint_access_token(self.install, "allow")
        headers = _sign_headers(token["session_key"], "GET", "/ai/138/tracks/trending", "")
        headers["HTTP_X_SIGNATURE"] = "\u00e9" * 64
        self.refused(self.call(token=token, **headers), 401, "unauthorized")

    def test_values_that_only_look_valid_never_reach_audius(self):
        for path, query in (("tracks/trending", "limit=1%0A"), ("tracks/trending", "limit=%D9%A3"),
                            ("tracks/search", "query=%FF%FE"), ("tracks/trending", "genre=%FF"), ("tracks", "ids=a%0A"),
                            ("tracks/trending", "format=xml"), ("tracks/trending", "format=json")):
            self.refused(self.call(path, query), 400, "invalid_request")
        self.audius.assert_not_called()

    def test_a_flood_of_parameters_is_400_not_500(self):
        self.refused(self.call(query="&".join(f"a{i}=1" for i in range(5001))), 400, "invalid_request")

    def test_other_methods_and_unknown_routes_answer_in_our_error_shape(self):
        bearer = {"HTTP_AUTHORIZATION": f"Bearer {auth.mint_access_token(self.install, 'allow')['access_token']}"}
        for method in ("post", "put", "patch", "delete"):
            r = getattr(self.client, method)("/ai/138/tracks/trending", **bearer)
            self.refused(r, 405, "method_not_allowed")
            self.assertIn("GET", r["Allow"])
        self.refused(self.client.get(ATTEST), 405, "method_not_allowed")
        for path in ("nothing", "tracks/trending/", "tracks/a%2Fb", "attest/"):
            self.refused(self.call(path), 404, "unknown_route")
        self.audius.assert_not_called()

    def test_attest_refuses_unusable_values(self):
        good = {"install_id": "install-qa-0001", "nonce": "nonce-qa-0001", "integrity_token": "tok"}
        for change in ({"install_id": "install-qa\n"}, {"nonce": "   "}, {"nonce": "a\nb"}, {"nonce": "\ud800x"},
                       {"integrity_token": 5}, {"integrity_token": ["x"]}):
            r = self.client.post(ATTEST, data=json.dumps({**good, **change}), content_type="application/json")
            self.refused(r, 400, "invalid_request")

    def test_a_large_attest_body_without_a_declared_size_is_413(self):
        request = RequestFactory().post(ATTEST, data=b"{}", content_type="application/json")
        request._body, request.META["CONTENT_LENGTH"] = b"x" * 66000, ""
        self.refused(VDM00138AttestView.as_view()(request), 413, "payload_too_large")

    @override_settings(VDM00138_DAILY_LIMIT=1)
    def test_an_unexpected_error_is_a_logged_json_500_that_gives_the_unit_back(self):
        self.audius.side_effect = RuntimeError(f"boom {RUN_KEY}")
        with self.assertLogs("vdm00138.vdm00138_auth", "ERROR"):
            r = self.call()
        self.refused(r, 500, "server_error")
        self.assertNotIn(b"boom", r.content)
        self.audius.side_effect = lambda *a, **k: _audius()
        self.assertEqual(self.call().status_code, 200)


@override_settings(**{**BASE_SETTINGS, "VDM00138_STORE_RESPONSES": True})
class BadAudiusAnswerTests(_Mixin, TestCase):
    def test_a_wrong_kind_of_data_is_502_and_never_replaces_a_good_copy(self):
        for data in ("text", 5, True):
            self.answer(raw=json.dumps({"data": data}).encode())
            self.assertEqual(self.call().status_code, 502, data)
        audius.save(audius.Query("tracks_trending"), [TRACK])
        VDM00138SavedAnswer.objects.update(fetched_at=timezone.now() - timedelta(days=1))
        cache.clear()
        self.assertTrue(json.loads(self.call().content)["stale"])
        self.assertEqual(VDM00138SavedAnswer.objects.get().payload, [SAVED_TRACK])

    def test_null_data_is_not_found(self):
        self.answer(raw=b'{"data": null}')
        self.assertEqual(self.call("tracks/Zp6ZvE7").status_code, 404)

    def test_the_stream_route_only_returns_an_https_link(self):
        for data in ("http://node.example/x", "javascript:alert(1)", {"url": "https://x"}, []):
            self.answer(raw=json.dumps({"data": data}).encode())
            self.assertEqual(self.call("tracks/Zp6ZvE7/stream").status_code, 502, data)

    def test_a_timeout_in_the_middle_of_the_body_is_504(self):
        response = _audius()
        response.raw.read1.side_effect = ReadTimeoutError(None, None, "Read timed out.")
        self.audius.side_effect = lambda *a, **k: response
        self.assertEqual(self.call().status_code, 504)


class TimeLimitTests(TestCase):
    """One limit for the whole call, with the real HTTP library against a real (local) slow server."""

    def serve(self, *steps, headers=b"Content-Length: 40"):
        """A server that answers one request with `steps`: bytes to send or seconds to wait."""
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def run():
            connection = server.accept()[0]
            with connection:
                connection.recv(65536)
                try:
                    for step in (b"HTTP/1.1 200 OK\r\n" + headers + b"\r\n\r\n",) + steps:
                        time.sleep(step) if isinstance(step, float) else connection.sendall(step)
                except OSError:             # our side hung up, as it should
                    pass

        threading.Thread(target=run, daemon=True).start()
        return f"http://127.0.0.1:{server.getsockname()[1]}/"

    def test_a_body_that_trickles_in_is_cut_at_the_limit(self):
        for headers in (b"Content-Length: 40", b"Content-Length: 40\r\nConnection: close"):
            url = self.serve(*(b" ", 0.2) * 40, headers=headers)
            started = time.monotonic()
            with self.assertRaises(audius.UpstreamError) as caught:
                audius.http_get(url, {}, {}, 1)
            self.assertTrue(caught.exception.timeout)
            self.assertLess(time.monotonic() - started, 2)

    def test_waiting_and_reading_share_one_limit(self):
        url = self.serve(b" ", 0.6, b" ", 5.0)
        started = time.monotonic()
        with self.assertRaises(audius.UpstreamError) as caught:
            audius.http_get(url, {}, {}, 1)
        self.assertTrue(caught.exception.timeout)
        self.assertLess(time.monotonic() - started, 1.5)

    def test_normal_chunked_and_compressed_answers_are_read_whole_and_a_cut_one_is_an_error(self):
        body = json.dumps({"data": ["x" * 200_000]}).encode()
        packed = gzip.compress(body)
        chunked = b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in (packed[:50], packed[50:])) + b"0\r\n\r\n"
        for headers, sent in ((b"Content-Length: %d" % len(body), body),
                              (b"Content-Encoding: gzip\r\nContent-Length: %d" % len(packed), packed),
                              (b"Content-Encoding: gzip\r\nTransfer-Encoding: chunked", chunked)):
            self.assertEqual(audius.http_get(self.serve(sent, headers=headers), {}, {}, 5)[2], body, headers)
        with self.assertRaises(audius.UpstreamError) as caught:
            audius.http_get(self.serve(b"half"), {}, {}, 5)
        self.assertFalse(caught.exception.timeout)
        with patch.object(audius, "MAX_BODY_BYTES", 1000), self.assertRaises(audius.UpstreamError):
            audius.http_get(self.serve(packed, headers=b"Content-Encoding: gzip\r\nContent-Length: %d" % len(packed)), {}, {}, 5)


# ─── Country lists ────────────────────────────────────────────────────────────

def _mmdb(iso_code):
    """A real, minimal GeoLite2-Country file that knows one network: 1.0.0.0/8 -> `iso_code` (MaxMind DB format 2.0)."""
    def encode(value):
        if isinstance(value, dict):
            return bytes([7 << 5 | len(value)]) + b"".join(encode(k) + encode(v) for k, v in value.items())
        if isinstance(value, list):
            return bytes([len(value), 11 - 7]) + b"".join(map(encode, value))
        if isinstance(value, str):
            return bytes([2 << 5 | len(value)]) + value.encode()
        kind, number = value                                                # 5: uint16, 6: uint32, 9: uint64
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return (bytes([len(raw), kind - 7]) if kind > 7 else bytes([kind << 5 | len(raw)])) + raw

    nodes = 8
    tree = b""
    for depth, bit in enumerate(f"{1:08b}"):
        records = [nodes, nodes]                                            # "not found"
        records[int(bit)] = depth + 1 if depth + 1 < nodes else nodes + 16  # the next node, then the first data record
        tree += b"".join(record.to_bytes(3, "big") for record in records)
    metadata = {"node_count": (6, nodes), "record_size": (5, 24), "ip_version": (5, 4),
                "database_type": "GeoLite2-Country", "languages": ["en"], "binary_format_major_version": (5, 2),
                "binary_format_minor_version": (5, 0), "build_epoch": (9, 1), "description": {"en": "test"}}
    return tree + bytes(16) + encode({"country": {"iso_code": iso_code}}) + b"\xab\xcd\xefMaxMind.com" + encode(metadata)


@override_settings(**BASE_SETTINGS)
class CountryOfRequestTests(TestCase):
    """The real geoip2 library on a real (tiny) file."""

    def setUp(self):
        cache.clear()
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "GeoLite2-Country.mmdb")
        self.write("PK")
        reset = patch.object(geo, "_opened", (None, None))
        reset.start()
        self.addCleanup(reset.stop)

    def write(self, iso_code):
        with open(self.path + ".new", "wb") as file:
            file.write(_mmdb(iso_code))
        os.replace(self.path + ".new", self.path)

    def country(self, path=None, **headers):
        with override_settings(VDM00138_GEOIP_DB_PATH=self.path if path is None else path):
            return geo.country_of(RequestFactory().get("/", **headers))

    def test_the_address_set_by_nginx_decides_and_a_forged_forwarded_header_does_not(self):
        self.assertEqual(self.country(HTTP_X_REAL_IP="1.2.3.4"), "PK")
        self.assertEqual(self.country(HTTP_X_REAL_IP="9.9.9.9", HTTP_X_FORWARDED_FOR="1.2.3.4"), "")

    def test_a_private_unknown_or_malformed_address_has_no_country(self):
        for address in ("127.0.0.1", "10.0.0.5", "9.9.9.9", "2001:db8::1", "not-an-ip"):
            self.assertEqual(self.country(HTTP_X_REAL_IP=address), "", address)

    def test_a_missing_or_broken_file_has_no_country_and_is_logged_once(self):
        broken = self.path + ".broken"
        with open(broken, "wb") as file:
            file.write(b"not a database")
        for path in ("", self.path + ".missing", broken):
            cache.clear()
            with self.assertLogs("vdm00138.vdm00138_geo", "ERROR") as logs:
                self.assertEqual([self.country(path, HTTP_X_REAL_IP="1.2.3.4") for _ in range(3)], [""] * 3)
            self.assertEqual(len(logs.output), 1)

    def test_the_file_is_opened_once_and_again_only_when_it_is_replaced(self):
        with patch.object(geo.geoip2.database, "Reader", wraps=geo.geoip2.database.Reader) as reader:
            self.country(HTTP_X_REAL_IP="1.2.3.4")
            self.country(HTTP_X_REAL_IP="1.2.3.4")
            self.assertEqual(reader.call_count, 1)
            if os.name == "nt":
                self.skipTest("Windows does not replace a file that is open")
            self.write("BD")
            os.utime(self.path, ns=(1, 1))
            self.assertEqual(self.country(HTTP_X_REAL_IP="1.2.3.4"), "BD")
            self.assertEqual(reader.call_count, 2)


def _song(song_id, artist="art1", genre="Pop", plays=1, released="2026-12-01T00:00:00Z", **extra):
    return {"id": song_id, "title": song_id, "genre": genre, "play_count": plays, "release_date": released,
            "access": {"stream": True}, "stream": {"url": "https://node.example/x"},
            "user": {"id": artist, "erc_wallet": "0xabc"}, **extra}


def _artist(audius_id="art1", country="PK", **extra):
    return VDM00138Artist.objects.create(audius_id=audius_id, name=audius_id, country=country, **extra)


@override_settings(**{**BASE_SETTINGS, "VDM00138_STORE_RESPONSES": True})
class CountryListTests(_Mixin, TestCase):
    def setUp(self):
        super().setUp()
        lookup = patch.object(geo, "country_of", side_effect=lambda request: self.country)
        self.lookup = lookup.start()
        self.addCleanup(lookup.stop)
        self.country = "PK"
        self.fill("art1", "PK", _song("old-hit", plays=90, released="2026-01-01T00:00:00Z"),
                  _song("new", plays=5, released="2026-12-30T00:00:00Z"), _song("rock", genre="Rock", plays=50))
        self.fill("art2", "BD", _song("bd", "art2", plays=999, released="2026-12-31T00:00:00Z"))
        self.audius.reset_mock()

    def fill(self, audius_id, country, *songs):
        self.answer(list(songs))
        catalog.refresh_songs(_artist(audius_id, country))
        self.answer()

    def ids(self, *args, **kwargs):
        response = self.call(*args, **kwargs)
        self.assertEqual(response.status_code, 200, response.content)
        return [song["id"] for song in response.json()["data"]]

    def test_each_country_gets_only_its_own_songs_and_audius_is_not_called(self):
        self.assertEqual(self.ids(), ["old-hit", "rock", "new"])
        self.assertEqual(self.ids("tracks/latest"), ["new", "rock", "old-hit"])
        self.country = "BD"
        self.assertEqual(self.ids(), ["bd"])
        self.audius.assert_not_called()

    def test_india_and_pakistan_share_each_others_songs_but_ungrouped_countries_do_not(self):
        # IN and PK are one region group: each user is served the other country's songs too, merged and ordered across both.
        self.fill("art3", "IN", _song("in-top", "art3", plays=500))
        self.audius.reset_mock()
        self.country = "PK"
        self.assertEqual(self.ids(), ["in-top", "old-hit", "rock", "new"])       # a PK user now sees the Indian song
        self.country = "IN"
        self.assertEqual(self.ids(), ["in-top", "old-hit", "rock", "new"])       # and an Indian user sees Pakistan's songs
        self.country = "BD"                                                       # a country in no group stays on its own
        self.assertEqual(self.ids(), ["bd"])
        self.audius.assert_not_called()

    def test_genre_limit_and_offset_work_inside_the_country(self):
        self.assertEqual(self.ids(query="genre=Pop"), ["old-hit", "new"])
        self.assertEqual(self.ids(query="limit=1&offset=1"), ["rock"])
        self.assertEqual(self.ids("tracks/latest", "genre=Pop&limit=1"), ["new"])
        self.assertEqual(self.ids(query="time=week"), ["old-hit", "rock", "new"])
        self.assertEqual(self.call(query="limit=0").status_code, 400)

    def test_a_country_without_songs_is_an_empty_list_not_the_global_one(self):
        self.country = "FR"
        self.assertEqual(self.ids(), [])
        self.assertEqual(self.ids(query="genre=Jazz"), [])
        self.audius.assert_not_called()

    def test_the_global_list_is_served_when_the_country_is_unknown_or_nothing_is_imported_yet(self):
        self.country = ""
        self.assertEqual(self.ids(), ["Zp6ZvE7"])
        self.country = "PK"
        VDM00138Artist.objects.all().delete()
        self.assertEqual(self.ids("tracks/latest"), ["Zp6ZvE7"])
        self.assertEqual(self.audius.call_count, 2)

    def test_search_and_every_other_route_stay_global(self):
        for path, query in (("tracks/search", "query=love"), ("search", "query=love"), ("tracks/trending/underground", ""),
                            ("playlists/trending", ""), ("artists/top", "")):
            self.assertEqual(self.ids(path, query), ["Zp6ZvE7"], path)
        self.lookup.assert_not_called()

    def test_with_the_switch_off_or_a_broken_table_the_global_list_is_served(self):
        with override_settings(VDM00138_STORE_RESPONSES=False):
            self.assertEqual(self.ids(), ["Zp6ZvE7"])
        with patch.object(catalog.VDM00138Track.objects, "filter", side_effect=DatabaseError("x")):
            self.assertEqual(self.ids(), ["Zp6ZvE7"])

    def test_a_country_whose_first_songs_are_not_there_yet_gets_the_global_list(self):
        self.country = "FR"
        artist = _artist("fr", "FR")
        self.assertEqual(self.ids(), ["Zp6ZvE7"])
        VDM00138Artist.objects.filter(pk=artist.pk).update(checked_at=timezone.now())
        self.assertEqual(self.ids(), [])                    # asked, and there is nothing to play

    def test_songs_that_missed_their_weekly_refresh_are_marked_stale(self):
        self.assertFalse(self.call().json()["stale"])
        VDM00138Track.objects.filter(audius_id="rock").update(checked_at=timezone.now() - timedelta(days=9))
        self.assertTrue(self.call().json()["stale"])
        self.assertFalse(self.call(query="genre=Pop").json()["stale"])

    def test_a_country_list_is_free_and_carries_no_wallet_or_signed_link(self):
        with override_settings(VDM00138_DAILY_LIMIT=1):
            for _ in range(3):
                self.assertEqual(self.call().status_code, 200)
        song = self.call().json()["data"][0]
        self.assertNotIn("stream", song)
        self.assertEqual(song["user"], {"id": "art1"})

    def test_one_list_takes_one_query(self):
        with self.assertNumQueries(1):
            catalog.serve(audius.Query("tracks_trending"), "PK")


@override_settings(**{**BASE_SETTINGS, "VDM00138_STORE_RESPONSES": True, "VDM00138_REFRESH_BATCH": 3})
class CountryCatalogTests(_Mixin, TestCase):
    def setUp(self):
        super().setUp()
        for target, name, value in ((catalog, "_locations", lambda: {"lahore, pakistan": "PK", "dhaka": "BD"}),
                                    (audius, "FIXED_LIST", (("tracks_trending", ()),))):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def user(self, audius_id, location, **extra):
        return {"id": audius_id, "handle": audius_id, "name": audius_id, "location": location, "track_count": 3, **extra}

    def songs(self):
        return set(VDM00138Track.objects.values_list("audius_id", flat=True))

    def test_only_active_artists_with_songs_and_a_known_country_are_kept(self):
        kept = catalog.save_artists([
            self.user("a", " Lahore,  PAKISTAN "), self.user("b", "Dhaka"), self.user("c", "the moon"), self.user("d", None),
            self.user("e", "Dhaka", track_count=0), self.user("f", "Dhaka", is_deactivated=True)])
        self.assertEqual(kept, 2)
        self.assertEqual(dict(VDM00138Artist.objects.values_list("audius_id", "country")), {"a": "PK", "b": "BD"})

    def test_when_there_is_not_room_for_all_every_country_keeps_its_most_followed_artists(self):
        users = [self.user(f"pk{n}", "Lahore, Pakistan", follower_count=100 + n) for n in range(5)]
        users += [self.user("bd0", "Dhaka", follower_count=1)]
        with override_settings(VDM00138_REFRESH_MAX_CALLS=4 + len(audius.FIXED_LIST)):      # 90% of 4 calls
            catalog.save_artists(users)
        self.assertEqual(set(VDM00138Artist.objects.values_list("audius_id", flat=True)), {"bd0", "pk4", "pk3"})

    def test_the_import_reads_every_list_once_survives_a_bad_page_and_can_be_repeated(self):
        def answer(url, params, **kwargs):
            if "genre" in url:
                return _audius([self.user("b", "Dhaka"), "junk", {}])
            return _audius(status=500) if ("offset", "100") in params else _audius([self.user("a", "Lahore, Pakistan")])

        self.audius.side_effect = answer
        with patch.object(catalog, "TOP_ARTISTS", 300), patch.object(catalog, "GENRE_ARTISTS", 100):
            for _ in range(2):
                out = StringIO()
                call_command("import_vdm00138_artists", stdout=out)
                self.assertIn("2 artists", out.getvalue())
        self.assertEqual(VDM00138Artist.objects.count(), 2)
        self.assertEqual(self.used(), (0, 2 * (3 + len(audius.MAIN_GENRES))))

    def test_the_import_stops_when_the_budget_is_used_up_or_the_switch_is_off(self):
        self.spend(refresh=495000)
        with self.assertRaises(CommandError):
            call_command("import_vdm00138_artists", stdout=StringIO())
        with override_settings(VDM00138_STORE_RESPONSES=False), self.assertRaises(CommandError):
            call_command("import_vdm00138_artists", stdout=StringIO())
        self.audius.assert_not_called()

    def test_songs_that_cannot_be_played_or_belong_to_others_are_not_kept(self):
        self.answer([
            _song("good"), _song("good"), _song("hidden", is_unlisted=True), _song("deleted", is_delete=True),
            _song("paid", access={"stream": False}), _song("other", artist="someone"), _song("undated", released="soon"),
            _song("created", released=None, created_at="2026-12-01T00:00:00"), "junk", {}])
        catalog.refresh_songs(_artist())
        self.assertEqual(self.songs(), {"good", "created"})

    def test_a_refresh_updates_adds_and_removes_songs(self):
        artist = _artist()
        self.answer([_song("keep", plays=1), _song("gone")])
        catalog.refresh_songs(artist)
        self.answer([_song("keep", plays=8), _song("fresh")])
        catalog.refresh_songs(artist)
        self.assertEqual(self.songs(), {"keep", "fresh"})
        self.assertEqual(VDM00138Track.objects.get(audius_id="keep").play_count, 8)

    def test_the_weekly_run_takes_the_fixed_list_then_the_artists_then_the_other_answers(self):
        audius.save(audius.Query("track", "asked"), {"id": "x"})
        VDM00138SavedAnswer.objects.update(checked_at=timezone.now() - timedelta(days=30))
        _artist("seen", checked_at=timezone.now() - timedelta(days=30))
        _artist("never")
        _artist("this-week", checked_at=timezone.now())
        self.audius.reset_mock()
        outcome, done = refresh.run_batch()
        while outcome == refresh.MORE:
            outcome, done = refresh.run_batch(done)
        asked = [call.args[0].removeprefix(audius.BASE_URL) for call in self.audius.call_args_list]
        self.assertEqual(asked, ["tracks/trending", "users/never/tracks", "users/seen/tracks", "tracks/asked"])
        self.assertEqual((outcome, done), (refresh.DONE, 4))

    def test_many_artists_leave_calls_for_the_answers_users_asked_for(self):
        audius.save(audius.Query("track", "asked"), {"id": "x"})
        VDM00138SavedAnswer.objects.update(checked_at=timezone.now() - timedelta(days=20))
        for number in range(30):
            _artist(f"a{number}")
        with override_settings(VDM00138_REFRESH_MAX_CALLS=11):          # the fixed list, 9 artists, 1 answer
            outcome, done = refresh.run_batch()
            while outcome == refresh.MORE:
                outcome, done = refresh.run_batch(done)
        asked = [call.args[0].removeprefix(audius.BASE_URL) for call in self.audius.call_args_list]
        self.assertEqual((outcome, done, asked[-1]), (refresh.CAPPED, 11, "tracks/asked"))
        self.assertEqual(sum(path.startswith("users/") for path in asked), 9)

    def test_a_removed_artist_goes_with_the_songs_and_an_outage_keeps_them(self):
        artist = _artist()
        self.answer([_song("s")])
        catalog.refresh_songs(artist)
        refresh.run_batch()
        VDM00138Artist.objects.update(checked_at=None)
        self.answer(status=500)
        self.assertEqual(refresh.run_batch()[0], refresh.UNAVAILABLE)
        self.assertEqual(self.songs(), {"s"})
        self.answer(status=404)
        refresh.run_batch()
        self.assertFalse(VDM00138Artist.objects.exists() or VDM00138Track.objects.exists())

    def test_an_artist_whose_songs_cannot_be_saved_does_not_look_like_an_outage(self):
        _artist()
        self.answer([_song("s")])
        with patch.object(refresh, "_due", side_effect=lambda size, done: refresh._due_artists(size)), \
                patch.object(catalog.VDM00138Track.objects, "bulk_create", side_effect=DatabaseError("x")):
            self.assertEqual(refresh.run_batch(), (refresh.MORE, 1))
            self.assertEqual(refresh.run_batch(1), (refresh.DONE, 1))

    def test_the_real_location_file_has_clean_keys_and_country_codes(self):
        places = json.loads(catalog.LOCATIONS_FILE.read_text(encoding="utf-8"))
        self.assertEqual({places[name] for name in ("pakistan", "bangladesh", "india")}, {"PK", "BD", "IN"})
        for place, country in places.items():
            self.assertEqual(place, catalog.same_place(place))
            self.assertRegex(country, r"\A[A-Z]{2}\Z")


# ─── Lyrics ───────────────────────────────────────────────────────────────────

def _record(record_id, track="My Song", artist="Right", duration=200.0, synced="[00:01.00] la", plain="la", **extra):
    return {"id": record_id, "trackName": track, "artistName": artist, "albumName": "A", "duration": duration,
            "instrumental": False, "plainLyrics": plain, "syncedLyrics": synced, "lyricsfile": "not for the app", **extra}


@override_settings(**BASE_SETTINGS)
class LyricsTests(_Mixin, TestCase):
    SONG = "track_name=My+Song&artist_name=Right&duration=200"

    def lrclib(self, with_artist=(), title_only=(), status=200, words=()):
        def answer(url, params, **kwargs):
            records = with_artist if "artist_name" in params else words if "q" in params else title_only
            return _audius(status=status, raw=json.dumps(list(records)).encode())
        self.audius.side_effect = answer

    def found(self, query=SONG):
        response = self.call("lyrics", query)
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["data"]["id"]

    def confident(self, query=SONG):
        return self.call("lyrics", query).json()["data"]["confident"]

    def test_name_artist_and_time_win_with_one_search(self):
        self.lrclib([_record(1, duration=260), _record(2, duration=202), _record(3, artist="Wrong")])
        self.assertEqual(self.found(), 2)
        self.assertEqual(self.audius.call_count, 1)

    def test_then_name_and_artist_then_name_and_time_then_the_name_alone(self):
        self.lrclib([_record(1, duration=260, synced=None)], [_record(3, artist="Wrong", duration=200)])
        self.assertEqual(self.found(), 1)
        self.assertEqual(self.audius.call_count, 1)
        self.audius.reset_mock()
        self.lrclib([], [_record(2, artist="Wrong", duration=300), _record(3, artist="Wrong", duration=203)])
        self.assertEqual(self.found("track_name=My+Song&artist_name=Right&duration=201"), 3)
        self.lrclib([], [_record(4, track="My Song 2"), _record(5, artist="Wrong", duration=300)])
        self.assertEqual(self.found(), 5)
        self.assertEqual(self.audius.call_count, 4)

    def test_the_time_may_differ_by_three_seconds_and_no_more(self):
        self.lrclib([], [_record(1, artist="A", duration=203.01), _record(2, artist="B", duration=203, synced=None)])
        self.assertEqual(self.found(), 2)

    def test_every_name_of_a_joint_credit_counts_as_the_artist(self):
        for sent, credit, same in (
                ("Right", "Other, Right", True), ("Right", "Other/Right", True), ("Right", "Other feat. RIGHT", True),
                ("Right & Other", "Right", True), ("AC/DC", "AC/DC", True), ("Right", "Right Said Fred", False),
                ("Right", "Brandright and Co", False), ("", "Right", False), ("Right", None, False)):
            self.assertEqual(lyrics._same_artist(lyrics._credit(credit), lyrics._credit(sent)), same, (sent, credit))

    def test_a_song_name_with_the_singer_in_it_is_found_by_its_words(self):
        name = "track_name=The-Singer-My-Song-Live&artist_name=uploader"
        self.lrclib(words=[_record(1, track="Song", artist="Other"), _record(2, track="My Song", artist="Other"),
                           _record(3, track="My Song", artist="Band, The Singer", synced=None), _record(4, track="My Song Two"),
                           _record(5, track="Singer", artist="The Singer")])
        self.assertEqual((self.found(name), self.confident(name)), (3, True))
        self.assertEqual(self.audius.call_args.kwargs["params"], {"q": "the singer my song live"})
        cache.clear()
        self.lrclib(words=[_record(1, track="Song", artist="Other"), _record(2, track="My Song", artist="Other")])
        self.assertEqual((self.found(name), self.confident(name)), (2, False))
        cache.clear()
        self.lrclib(words=[_record(1, track="Singer", artist="Singer")])        # one word is not both the title and the artist
        self.assertEqual((self.found(name), self.confident(name)), (1, False))

    def test_the_word_search_runs_only_without_an_exact_title_and_never_returns_a_title_that_does_not_fit(self):
        self.lrclib([], [_record(1, artist="Wrong", duration=300)], words=[_record(2)])
        self.assertEqual(self.found(), 1)
        self.assertEqual(self.audius.call_count, 2)
        self.lrclib([], [_record(1, track="Song")], words=[_record(2, track="My Song")])        # part of the name is not an exact title
        self.assertEqual(self.found("track_name=My+Song+Live"), 2)
        self.lrclib(words=[_record(2, track="My Song Two"), _record(3, track="Son"), _record(4, track=""), _record(5, track=None)])
        self.assertEqual(self.call("lyrics", "track_name=My+Song+Here").status_code, 404)

    def test_confident_needs_the_artist_or_enough_records_that_agree(self):
        def wrong(number, duration=200.0, artist="Wrong"):
            return _record(number, artist=artist, duration=duration)

        for expected, with_artist, title_only in (
                (True, [_record(1, duration=900)], []),                                             # the artist is enough
                (True, [], [wrong(1), wrong(2, 300), wrong(3, 400)]),                               # all by the matched artist
                (True, [], [wrong(1, 202), wrong(2, 300, "B"), wrong(3, 198, "C"), wrong(4, 300, "D")]),        # exactly half
                (False, [], [wrong(1, 202), wrong(2, 300, "B"), wrong(3, 300, "C")]),               # less than half
                (False, [], [wrong(1, 202.5), wrong(2, 202.5), wrong(3, 202.5)]),                   # chosen, but over 2 seconds
                (False, [], [wrong(1), wrong(2)]),                                                  # only two records
                (False, [], [wrong(1), wrong(1), wrong(2)]),                                        # the same record twice
                (False, [], [wrong(1), wrong(2), _record(3, track="Other", artist="Wrong")])):      # another title
            with self.subTest(with_artist=with_artist, title_only=title_only):
                self.lrclib(with_artist, title_only)
                self.assertIs(self.confident(), expected)
        self.lrclib([], [wrong(1), wrong(2), wrong(3)])
        self.assertIs(self.confident("track_name=My+Song&artist_name=Right"), False)                # no time sent

    def test_case_punctuation_and_scripts_are_compared_correctly(self):
        self.lrclib([_record(1, track="MY  song!", artist="right")])
        self.assertEqual(self.found(), 1)
        self.lrclib([], [_record(1, track="\u0915\u093f"), _record(2, track="\u0915\u0940")])     # differ only in the vowel sign
        self.assertEqual(self.found("track_name=%E0%A4%95%E0%A5%80"), 2)

    def test_records_without_lyrics_are_skipped_and_timed_lyrics_are_preferred(self):
        self.lrclib([_record(1, synced=None, plain=None), _record(2, synced=None), _record(3, duration=201)])
        self.assertEqual(self.found(), 3)
        self.lrclib([_record(4, synced=None, plain=None, instrumental=True)])
        self.assertEqual(self.found(), 4)

    def test_the_answer_has_our_fields_only_and_no_match_is_404(self):
        self.lrclib([_record(1)])
        self.assertEqual(set(self.call("lyrics", self.SONG).json()["data"]), {*lyrics.FIELDS, "confident"})
        self.lrclib([_record(1, track="Another")], ["junk", {}])
        response = self.call("lyrics", self.SONG)
        self.assertEqual((response.status_code, _err(response)["type"]), (404, "not_found"))

    def test_the_song_name_alone_is_enough_and_bad_values_never_reach_lrclib(self):
        self.lrclib(title_only=[_record(1)])
        self.assertEqual(self.found("track_name=My+Song"), 1)
        self.audius.reset_mock()
        for query in ("", "track_name=", "track_name=%20", "track_name=a%00b", "track_name=%FF", "track_name=a&track_name=b",
                      "track_name=a&x=1", "track_name=a&duration=0", "track_name=a&duration=3601", "track_name=a&duration=nan",
                      "track_name=a&duration=-5", "track_name=a&duration=1e3", "track_name=a&duration=%D9%A3"):
            self.assertEqual(self.call("lyrics", query).status_code, 400, query)
        self.audius.assert_not_called()

    def test_failures_are_mapped_and_audius_is_neither_charged_nor_paused(self):
        for status, expected in ((500, 502), (302, 502), (429, 503)):
            self.lrclib(status=status)
            self.assertEqual(self.call("lyrics", self.SONG).status_code, expected)
        cache.clear()                                       # the 429 paused LRCLIB
        self.audius.side_effect = requests.Timeout("https://lrclib.net/secret")
        response = self.call("lyrics", self.SONG)
        self.assertEqual(response.status_code, 504)
        self.assertNotIn(b"lrclib", response.content)
        for raw in (b"<html>", b'{"a": 1}'):
            self.audius.side_effect = lambda *a, **k: _audius(raw=raw)
            self.assertEqual(self.call("lyrics", self.SONG).status_code, 502)
        self.assertFalse(budget.paused())
        self.assertEqual(self.used(), (0, 0))

    def test_lrclib_is_left_alone_after_three_failures_in_a_row_or_one_429(self):
        self.lrclib([_record(1)], status=500)
        self.assertEqual([self.call("lyrics", self.SONG).status_code for _ in range(2)], [502, 502])
        self.lrclib([_record(1)])
        self.assertEqual(self.found(), 1)                   # a success starts the count again
        self.lrclib(status=500)
        self.assertEqual([self.call("lyrics", self.SONG).status_code for _ in range(3)], [502] * 3)
        self.audius.reset_mock()
        response = self.call("lyrics", "track_name=Another")
        self.assertEqual((response.status_code, response["Retry-After"]), (503, "30"))
        cache.clear()
        self.lrclib(status=429)
        self.assertEqual([self.call("lyrics", self.SONG).status_code for _ in range(2)], [503, 503])
        self.assertEqual(self.audius.call_count, 1)

    @override_settings(VDM00138_STORE_RESPONSES=True)
    def test_a_song_is_looked_up_once_a_week_and_the_old_copy_covers_an_outage(self):
        self.lrclib([], [_record(5, artist="Wrong", duration=300)])
        self.assertEqual([self.found(), self.found(), self.found("track_name=my++SONG&artist_name=right&duration=200.0")], [5] * 3)
        self.assertEqual(self.audius.call_count, 2)         # the two searches of the first request
        VDM00138SavedAnswer.objects.update(fetched_at=timezone.now() - timedelta(days=8))
        self.lrclib(status=500)
        self.assertTrue(self.call("lyrics", self.SONG).json()["stale"])
        self.lrclib([_record(6)])
        self.assertEqual(self.found(), 6)

    @override_settings(VDM00138_STORE_RESPONSES=True)
    def test_an_answer_saved_under_older_rules_is_not_used(self):
        with patch.object(lyrics, "RULES_VERSION", "1"):
            self.lrclib([_record(1)])
            self.assertEqual(self.found(), 1)
        self.lrclib([_record(2)])
        self.assertEqual(self.found(), 2)

    def test_an_unknown_song_is_remembered_for_a_while(self):
        self.lrclib()
        self.assertEqual([self.call("lyrics", self.SONG).status_code for _ in range(3)], [404] * 3)
        self.assertEqual(self.audius.call_count, 3)

    def test_the_audius_key_is_not_sent_and_all_searches_share_one_time_limit(self):
        clock = [1000.0]

        def slow(url, headers, timeout, **kwargs):
            self.assertEqual(url, lyrics.SEARCH_URL)
            self.assertNotIn("Authorization", headers)
            waited.append(timeout.total)
            clock[0] += {1: 10, 2: 4}.get(len(waited), 0)
            return _audius(raw=b"[]")

        waited = []
        self.audius.side_effect = slow
        with patch("vdm00138.vdm00138_lyrics.time.monotonic", side_effect=lambda: clock[0]):
            self.assertRaises(audius.UpstreamRejected, lyrics.find, "My Song", "Right", 200)
        self.assertEqual(waited, [15, 5, 1])

    def test_it_needs_the_bearer_and_respects_the_minute_limit(self):
        self.assertEqual(self.client.get("/ai/138/lyrics?" + self.SONG).status_code, 401)
        self.lrclib([_record(1)])
        with override_settings(VDM00138_PER_MINUTE_LIMIT=1):
            self.assertEqual([self.call("lyrics", self.SONG).status_code for _ in range(2)], [200, 429])


class SwaggerTests(TestCase):
    def test_every_route_is_documented_under_the_project_tag(self):
        paths = SchemaGenerator().get_schema(request=None, public=True)["paths"]
        expected = {"/ai/138/attest", "/ai/138/lyrics"} | {"/ai/138/" + route.replace("<str:target>", "{target}") for route, _ in ROUTES}
        documented = {p for p, item in paths.items() if p.startswith("/ai/138/")}
        self.assertEqual(documented, expected)
        for p in expected:
            self.assertEqual([op["tags"] for op in paths[p].values()], [["VDM00138"]], p)
