"""Tests for the redeem-code endpoints (redeem_codes/views/redeem.py), run once per registered project.

POST /api/<slug>/redeem and GET /api/<slug>/status, signed with the keystore device key. Device enrollment and signature
checking are covered in test_device_auth.py; here a software EC key stands in for the device.

Covers: the three outcomes (valid / invalid / unavailable), the order of the checks, normalization, the DB row versus the env
defaults, the wrong-guess lockout (per device and per IP, reset by a correct code, not triggered by malformed or switch-OFF
requests), the statistics counter, and unauthenticated access.
"""

import json
import logging
from unittest.mock import patch

from django.core.cache import cache
from django.test import override_settings
from rest_framework.test import APITestCase

from redeem_codes.device_testing import SignedClientMixin, make_device, sign_headers
from redeem_codes.models import RedeemConfig, current_config, normalize_code
from redeem_codes.testing_registry import PROJECTS, setUpModule, tearDownModule  # noqa: F401

LOCMEM = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "redeem-tests",
    }
}
CODE = "48-253"


def ov(project, **kw):
    """Settings overrides of one project: ov(p, REDEEM_ENABLED=False) -> {"<ID>_REDEEM_ENABLED": False}."""
    return {f"{project.id}_{k}": v for k, v in kw.items()}


def base_settings(project):
    return dict(
        CACHES=LOCMEM,
        GENORA_TRUSTED_PROXY_COUNT=0,
        **ov(project, DEVICE_AUTH={"ENFORCE_ATTESTATION": False}, REDEEM_CODE=CODE, REDEEM_ENABLED=True,
             MAX_WRONG_ATTEMPTS=3, MAX_WRONG_ATTEMPTS_PER_IP=6, ATTEMPT_WINDOW_SECONDS=3600),
    )


def build_tests(P):
    """All redeem test classes of one project (closures over `P`, so settings names and URLs are the project's own)."""
    REDEEM = P.prefix + "redeem"
    STATUS = P.prefix + "status"

    class _Base(SignedClientMixin, APITestCase):
        PROJECT = P

        def setUp(self):
            cache.clear()
            self.enroll_test_device()

        def redeem(self, code, *, raw=None, device=None):
            body = raw if raw is not None else json.dumps({"code": code}).encode()
            if device is None:
                return self.signed("POST", REDEEM, body=body)
            dev, key = device
            headers = sign_headers(P, dev, key, method="POST", path=REDEEM, body=body)
            return self.client.post(REDEEM, data=body, content_type="application/json", secure=True, **headers)

        def error(self, response):
            return response.json()["error"]

    @override_settings(**base_settings(P))
    class RedeemOutcomeTests(_Base):
        def test_correct_code_and_switch_on_is_redeemed(self):
            res = self.redeem(CODE)
            self.assertEqual(res.status_code, 200, res.content)
            self.assertEqual(res.json(), {"redeemed": True})

        def test_wrong_code_is_invalid_code(self):
            res = self.redeem("NOPE-0000")
            self.assertEqual(res.status_code, 400)
            self.assertEqual(self.error(res), {"code": 400, "type": "invalid_code", "message": "Invalid redeem code."})

        @override_settings(**ov(P, REDEEM_ENABLED=False))
        def test_correct_code_with_switch_off_is_unavailable(self):
            res = self.redeem(CODE)
            self.assertEqual(res.status_code, 503)
            err = self.error(res)
            self.assertEqual((err["code"], err["type"]), (503, "redeem_unavailable"))

        @override_settings(**ov(P, REDEEM_ENABLED=False))
        def test_wrong_code_with_switch_off_is_still_invalid_code(self):
            res = self.redeem("NOPE-0000")
            self.assertEqual(res.status_code, 400)
            self.assertEqual(self.error(res)["type"], "invalid_code")

        def test_case_spaces_and_dashes_are_ignored(self):
            for typed in (CODE.replace("-", ""), "  48 253 ", "4825-3", " 4-8-2-5-3 "):
                with self.subTest(typed=typed):
                    self.assertEqual(self.redeem(typed).status_code, 200)

        def test_a_near_miss_is_not_accepted(self):
            for typed in (CODE[:-1], CODE.replace("4", "5", 1)):  # two misses: one under the lockout cap of 3
                with self.subTest(typed=typed):
                    self.assertEqual(self.redeem(typed).status_code, 400)
            self.assertEqual(self.redeem(CODE).status_code, 200)

        def test_redeeming_twice_works_the_code_is_reusable(self):
            self.assertEqual(self.redeem(CODE).status_code, 200)
            self.assertEqual(self.redeem(CODE).status_code, 200)

        def test_two_devices_can_both_redeem(self):
            other = make_device(P)
            self.assertEqual(self.redeem(CODE).status_code, 200)
            self.assertEqual(self.redeem(CODE, device=other).status_code, 200)

        def test_the_code_never_appears_in_responses_or_logs(self):
            with self.assertLogs("redeem_codes", level=logging.INFO) as logs:
                ok = self.redeem(CODE)
                bad = self.redeem("WRONG-GUESS-1")
            for text in (ok.content.decode(), bad.content.decode(), "\n".join(logs.output)):
                self.assertNotIn(CODE, text)
                self.assertNotIn("WRONG-GUESS-1", text)

    @override_settings(**base_settings(P))
    class RedeemValidationTests(_Base):
        def assert_invalid_request(self, res):
            self.assertEqual(res.status_code, 400, res.content)
            self.assertEqual(self.error(res)["type"], "invalid_request")

        def test_malformed_bodies_are_invalid_request(self):
            for raw in (b"", b"{nope", b"[1,2]", b'"just a string"', b"{}", b'{"code": null}',
                        b'{"code": 12345}', b'{"code": ""}', b'{"code": "   "}', b'{"code": ["a"]}'):
                with self.subTest(raw=raw):
                    self.assert_invalid_request(self.redeem(None, raw=raw))

        def test_a_code_longer_than_64_chars_is_invalid_request(self):
            self.assert_invalid_request(self.redeem("A" * 65))
            self.assertEqual(self.redeem("A" * 64).status_code, 400)  # 64 is allowed (just a wrong code)

        def test_malformed_requests_do_not_count_as_guesses(self):
            for _ in range(10):
                self.assert_invalid_request(self.redeem(None, raw=b"{}"))
            self.assertEqual(self.redeem(CODE).status_code, 200)

    @override_settings(**base_settings(P))
    class LockoutTests(_Base):
        def test_wrong_guesses_past_the_cap_lock_the_device_even_for_the_correct_code(self):
            for _ in range(3):
                self.assertEqual(self.redeem("NOPE-0000").status_code, 400)
            res = self.redeem(CODE)  # correct, but the device is locked
            self.assertEqual(res.status_code, 429)
            self.assertEqual(self.error(res)["type"], "too_many_attempts")
            self.assertEqual(res["Retry-After"], "3600")

        def test_a_locked_device_does_not_lock_another_device_on_the_same_ip(self):
            for _ in range(3):
                self.redeem("NOPE-0000")
            other = make_device(P)
            # same test-client IP, but the IP cap (6) is not reached yet
            self.assertEqual(self.redeem(CODE, device=other).status_code, 200)

        def test_the_ip_cap_locks_every_device_behind_that_ip(self):
            devices = [make_device(P) for _ in range(4)]
            for dev in devices:                       # 4 devices x 2 wrong = 8 > per-IP cap of 6
                for _ in range(2):
                    self.redeem("NOPE-0000", device=dev)
            self.assertEqual(self.redeem(CODE, device=make_device(P)).status_code, 429)

        def test_a_correct_code_resets_the_devices_counter(self):
            for _ in range(2):
                self.redeem("NOPE-0000")
            self.assertEqual(self.redeem(CODE).status_code, 200)   # forgives the 2 misses
            for _ in range(2):
                self.redeem("NOPE-0000")
            self.assertEqual(self.redeem(CODE).status_code, 200)   # would be locked without the reset

        @override_settings(**ov(P, REDEEM_ENABLED=False))
        def test_switch_off_answers_do_not_burn_attempts(self):
            for _ in range(10):
                self.assertEqual(self.redeem(CODE).status_code, 503)
            with override_settings(**ov(P, REDEEM_ENABLED=True)):
                self.assertEqual(self.redeem(CODE).status_code, 200)

        def test_the_lockout_expires_with_the_window(self):
            for _ in range(3):
                self.redeem("NOPE-0000")
            self.assertEqual(self.redeem(CODE).status_code, 429)
            cache.clear()  # what the cache does when the window ends
            self.assertEqual(self.redeem(CODE).status_code, 200)

        def test_a_cache_outage_fails_open_instead_of_breaking_redeem(self):
            with patch("redeem_codes.limiter.cache") as broken:
                broken.get.side_effect = RuntimeError("redis down")
                broken.add.side_effect = RuntimeError("redis down")
                broken.incr.side_effect = RuntimeError("redis down")
                broken.delete.side_effect = RuntimeError("redis down")
                self.assertEqual(self.redeem(CODE).status_code, 200)
                self.assertEqual(self.redeem("NOPE-0000").status_code, 400)

    @override_settings(**base_settings(P))
    class ConfigSourceTests(_Base):
        def test_env_values_apply_until_the_row_exists(self):
            self.assertEqual(current_config(P), (CODE, True))

        def test_the_database_row_wins_once_it_exists(self):
            RedeemConfig.objects.create(project=P.id, code="99-777", enabled=False)
            self.assertEqual(current_config(P), ("99777", False))
            self.assertEqual(self.redeem(CODE).status_code, 400)       # the env code is no longer valid
            self.assertEqual(self.redeem("99-777").status_code, 503)   # new code, switch OFF

        def test_changing_the_row_takes_effect_immediately(self):
            row = RedeemConfig.objects.create(project=P.id, code=CODE, enabled=True)
            self.assertEqual(self.redeem(CODE).status_code, 200)
            row.enabled = False
            row.save()
            self.assertEqual(self.redeem(CODE).status_code, 503)
            row.enabled, row.code = True, "66-884"
            row.save()
            self.assertEqual(self.redeem(CODE).status_code, 400)
            self.assertEqual(self.redeem("66884").status_code, 200)

        def test_there_is_one_row_per_project(self):
            from django.db import IntegrityError, transaction
            RedeemConfig.objects.create(project=P.id, code="7", enabled=True)
            with self.assertRaises(IntegrityError), transaction.atomic():
                RedeemConfig.objects.create(project=P.id, code="8", enabled=False)
            self.assertEqual(RedeemConfig.objects.filter(project=P.id).count(), 1)

        @override_settings(**ov(P, REDEEM_CODE=""))
        def test_no_code_configured_is_a_clean_500_not_an_accept_all(self):
            res = self.redeem(CODE)
            self.assertEqual(res.status_code, 500)
            self.assertEqual(self.error(res)["type"], "server_error")
            self.assertEqual(self.redeem("").status_code, 400)          # empty input is rejected first

        def test_a_row_with_an_empty_code_is_not_an_accept_all(self):
            RedeemConfig.objects.create(project=P.id, code="", enabled=True)
            self.assertEqual(self.redeem("anything").status_code, 500)
            self.assertEqual(self.redeem("---").status_code, 500)

        def test_normalize_code(self):
            self.assertEqual(normalize_code(" ab-12 cd\t"), "AB12CD")
            self.assertEqual(normalize_code(None), "")

    @override_settings(**base_settings(P))
    class CounterTests(_Base):
        def test_successful_redeems_are_counted_and_failures_are_not(self):
            RedeemConfig.objects.create(project=P.id, code=CODE, enabled=True)
            self.redeem(CODE)
            self.redeem("NOPE-0000")
            self.redeem(CODE)
            row = RedeemConfig.objects.get(project=P.id)
            self.assertEqual(row.redeem_count, 2)
            self.assertIsNotNone(row.last_redeemed_at)

        def test_a_counter_failure_never_fails_a_valid_redeem(self):
            RedeemConfig.objects.create(project=P.id, code=CODE, enabled=True)
            with patch("redeem_codes.views.redeem.RedeemConfig.objects") as qs:
                qs.filter.side_effect = RuntimeError("db hiccup")
                with patch("redeem_codes.views.redeem.current_config", return_value=(CODE, True)):
                    self.assertEqual(self.redeem(CODE).status_code, 200)

    @override_settings(**base_settings(P))
    class StatusTests(_Base):
        def test_status_reports_the_switch(self):
            self.assertEqual(self.get_auth(STATUS).json(), {"redeem_enabled": True})
            with override_settings(**ov(P, REDEEM_ENABLED=False)):
                self.assertEqual(self.get_auth(STATUS).json(), {"redeem_enabled": False})

        def test_status_is_false_when_no_code_is_configured(self):
            with override_settings(**ov(P, REDEEM_CODE="")):
                self.assertEqual(self.get_auth(STATUS).json(), {"redeem_enabled": False})

        def test_status_never_returns_the_code(self):
            self.assertNotIn(CODE, self.get_auth(STATUS).content.decode())

        def test_status_follows_the_database_row(self):
            RedeemConfig.objects.create(project=P.id, code=CODE, enabled=False)
            self.assertEqual(self.get_auth(STATUS).json(), {"redeem_enabled": False})
            RedeemConfig.objects.filter(project=P.id).update(enabled=True)
            self.assertEqual(self.get_auth(STATUS).json(), {"redeem_enabled": True})

    @override_settings(**base_settings(P))
    class AuthRequiredTests(_Base):
        def test_unsigned_requests_are_401_and_never_reach_the_logic(self):
            res = self.client.post(REDEEM, data=json.dumps({"code": CODE}), content_type="application/json", secure=True)
            self.assertEqual(res.status_code, 401)
            self.assertEqual(self.error(res)["type"], "unauthorized")
            self.assertEqual(self.client.get(STATUS, secure=True).status_code, 401)

        def test_a_blocked_device_cannot_redeem(self):
            from redeem_codes.models import Device
            Device.objects.filter(pk=self.device.pk).update(status="blocked")
            res = self.redeem(CODE)
            self.assertEqual(res.status_code, 401)
            self.assertIn("blocked", self.error(res)["message"])

        def test_a_tampered_signature_is_rejected_even_with_the_right_code(self):
            body = json.dumps({"code": CODE}).encode()
            self.assertEqual(self.signed("POST", REDEEM, body=body, tamper=True).status_code, 401)

        def test_a_replayed_request_is_rejected(self):
            body = json.dumps({"code": CODE}).encode()
            self.assertEqual(self.signed("POST", REDEEM, body=body, nonce="fixed-nonce-redeem-1").status_code, 200)
            self.assertEqual(self.signed("POST", REDEEM, body=body, nonce="fixed-nonce-redeem-1").status_code, 401)

        def test_routes_are_registered_in_the_projects_own_namespace(self):
            from django.urls import resolve
            for route, name in (("redeem", "redeem"), ("status", "status"),
                                ("auth/challenge", "auth-challenge"), ("auth/enroll", "auth-enroll")):
                match = resolve(P.prefix + route)
                self.assertEqual(match.url_name, name)
                self.assertEqual(match.namespace, f"redeem_{P.slug}")

    return {c.__name__: c for c in (RedeemOutcomeTests, RedeemValidationTests, LockoutTests, ConfigSourceTests,
                                   CounterTests, StatusTests, AuthRequiredTests)}


for _project in PROJECTS:
    for _name, _cls in build_tests(_project).items():
        _cls.__name__ = _cls.__qualname__ = f"{_name}_{_project.id}"
        globals()[_cls.__name__] = _cls
del _project, _name, _cls
