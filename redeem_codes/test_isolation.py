"""Isolation between the projects that share the redeem-code engine.

Each project has its own redeem code and switch, its own device enrollment, its own signing prefix, its own URL prefix and its
own wrong-guess counters. A code, a device key or a lockout from one project must never have any effect in another.
"""

import json

from django.core.cache import cache
from django.test import override_settings
from rest_framework.test import APITestCase

from redeem_codes.device_testing import make_device, sign_headers
from redeem_codes.models import RedeemConfig
from redeem_codes.testing_registry import PROJECTS, setUpModule, tearDownModule  # noqa: F401

LOCMEM = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "redeem-isolation-tests"}}


def _code(n):
    """A valid redeem code (5 digits, only 2-9) that is different for every n."""
    digits = "23456789"
    return "".join(digits[(n // 8 ** k) % 8] for k in range(4, -1, -1))


CODES = {p.id: _code(i) for i, p in enumerate(PROJECTS)}
DB_CODES = {p.id: _code(i + 1000) for i, p in enumerate(PROJECTS)}



def _settings():
    s = dict(CACHES=LOCMEM, GENORA_TRUSTED_PROXY_COUNT=0)
    for p in PROJECTS:
        s.update({
            f"{p.id}_DEVICE_AUTH": {"ENFORCE_ATTESTATION": False},
            f"{p.id}_REDEEM_CODE": CODES[p.id],
            f"{p.id}_REDEEM_ENABLED": True,
            f"{p.id}_MAX_WRONG_ATTEMPTS": 3,
            # Per-IP cap must clear the cross-project wrong-code matrix these tests fire from the
            # single test IP: one project can receive up to len(PROJECTS) wrong guesses in a run
            # (see test_database_rows_are_scoped_per_project). Scale it so adding a project never
            # trips the cap. The per-IP 429 itself is not asserted here (lockout uses the per-device cap).
            f"{p.id}_MAX_WRONG_ATTEMPTS_PER_IP": 3 * len(PROJECTS),
            f"{p.id}_ATTEMPT_WINDOW_SECONDS": 3600,
        })
    return s


@override_settings(**_settings())
class RedeemProjectsAreIsolatedTests(APITestCase):
    def setUp(self):
        cache.clear()

    def _post(self, project, code, device=None, *, sign_as=None, scheme=None):
        """Signed POST of `code` to `project`'s /redeem. `sign_as` = project whose device/key signs (default: project)."""
        sign_project = sign_as or project
        dev, key = device or make_device(sign_project)
        body = json.dumps({"code": code}).encode()
        headers = sign_headers(sign_project, dev, key, method="POST", path=project.prefix + "redeem", body=body,
                               scheme=scheme)
        return self.client.post(project.prefix + "redeem", data=body, content_type="application/json",
                                secure=True, **headers)

    def test_each_projects_own_code_works_in_that_project_only(self):
        for p in PROJECTS:
            self.assertEqual(self._post(p, CODES[p.id]).status_code, 200, p.id)
            for other in PROJECTS:
                if other.id == p.id:
                    continue
                res = self._post(other, CODES[p.id])
                self.assertEqual(res.status_code, 400, f"{p.id} code accepted by {other.id}")
                self.assertEqual(res.json()["error"]["type"], "invalid_code")

    def test_a_device_enrolled_for_one_project_is_unknown_to_the_others(self):
        for p in PROJECTS:
            device = make_device(p)
            self.assertEqual(self._post(p, CODES[p.id], device=device).status_code, 200)
            for other in PROJECTS:
                if other.id == p.id:
                    continue
                # the same device id and key, signed with the other project's scheme, sent to the other project
                dev, key = device
                body = json.dumps({"code": CODES[other.id]}).encode()
                headers = sign_headers(other, dev, key, method="POST", path=other.prefix + "redeem", body=body)
                res = self.client.post(other.prefix + "redeem", data=body, content_type="application/json",
                                       secure=True, **headers)
                self.assertEqual(res.status_code, 401, f"{p.id} device accepted by {other.id}")
                self.assertIn("Unknown device", res.json()["error"]["message"])

    def test_a_signature_with_another_projects_scheme_never_verifies(self):
        a, b = PROJECTS[0], PROJECTS[1]
        device = make_device(b)
        res = self._post(b, CODES[b.id], device=device, scheme=a.scheme)
        self.assertEqual(res.status_code, 401)
        self.assertIn("Signature verification failed", res.json()["error"]["message"])

    def test_signing_prefixes_slugs_and_ids_are_unique(self):
        for attr in ("id", "slug", "scheme"):
            values = [getattr(p, attr) for p in PROJECTS]
            self.assertEqual(len(set(values)), len(values), attr)

    def test_switches_are_independent(self):
        target = PROJECTS[2]
        with override_settings(**{f"{target.id}_REDEEM_ENABLED": False}):
            self.assertEqual(self._post(target, CODES[target.id]).status_code, 503)
            for other in PROJECTS:
                if other.id != target.id:
                    self.assertEqual(self._post(other, CODES[other.id]).status_code, 200, other.id)

    def test_lockout_in_one_project_does_not_lock_another_even_on_the_same_ip(self):
        p, others = PROJECTS[1], [x for x in PROJECTS if x.id != PROJECTS[1].id]
        device = make_device(p)
        for _ in range(3):
            self._post(p, "WRONG-0000", device=device)
        self.assertEqual(self._post(p, CODES[p.id], device=device).status_code, 429)
        for other in others:
            self.assertEqual(self._post(other, CODES[other.id]).status_code, 200, other.id)

    def test_database_rows_are_scoped_per_project(self):
        for p in PROJECTS:
            RedeemConfig.objects.create(project=p.id, code=DB_CODES[p.id], enabled=True)
        for p in PROJECTS:
            self.assertEqual(self._post(p, DB_CODES[p.id]).status_code, 200, p.id)
            self.assertEqual(self._post(p, CODES[p.id]).status_code, 400, p.id)   # env code superseded by its own row
            for other in PROJECTS:
                if other.id != p.id:
                    self.assertEqual(self._post(p, DB_CODES[other.id]).status_code, 400, f"{other.id} row used by {p.id}")

    def test_url_prefixes_are_distinct_and_resolve_to_their_own_project(self):
        from django.urls import resolve
        for p in PROJECTS:
            for route in ("redeem", "status"):
                match = resolve(p.prefix + route)
                self.assertEqual(match.func.view_class.project.id, p.id)
