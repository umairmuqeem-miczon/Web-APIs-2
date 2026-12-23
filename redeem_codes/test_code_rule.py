"""The redeem-code rule: at most 5 characters, only the digits 2-9 (no 0, no 1), for every project.

Checked in the model (admin and every other write path), in the env loader, in the startup check, and in the env files that
ship with the repo.
"""

import re
from pathlib import Path

from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import SimpleTestCase, TestCase, override_settings

from redeem_codes.checks import redeem_env_codes_follow_the_rule
from redeem_codes.models import (
    ALLOWED_CODE_CHARS, MAX_CODE_LENGTH, RedeemConfig, code_problem, current_config, validate_redeem_code,
)
from redeem_codes.testing_registry import PROJECTS, setUpModule, tearDownModule  # noqa: F401

REPO = Path(__file__).resolve().parent.parent
BAD_CODES = ["234567", "2345 67", "23-45-67", "0", "1", "10234", "20345", "21345", "ABC", "2A3", "23.5", "23_5", "٢٣٤"]
GOOD_CODES = ["2", "23", "98765", "98-765", " 9 8 7 6 5 ", "22222", "99999", ""]


class CodeRuleTests(SimpleTestCase):
    def test_constants(self):
        self.assertEqual(MAX_CODE_LENGTH, 5)
        self.assertEqual(ALLOWED_CODE_CHARS, "23456789")

    def test_bad_codes_are_rejected(self):
        for code in BAD_CODES:
            with self.subTest(code=code):
                self.assertIsNotNone(code_problem(code))
                with self.assertRaises(ValidationError):
                    validate_redeem_code(code)

    def test_good_codes_are_accepted(self):
        for code in GOOD_CODES:
            with self.subTest(code=code):
                self.assertIsNone(code_problem(code))
                validate_redeem_code(code)


class ModelRuleTests(TestCase):
    def test_saving_a_bad_code_is_refused_for_every_project(self):
        for p in PROJECTS:
            for code in BAD_CODES:
                with self.subTest(project=p.id, code=code):
                    with self.assertRaises(ValidationError):
                        RedeemConfig.objects.create(project=p.id, code=code, enabled=True)
        self.assertEqual(RedeemConfig.objects.count(), 0)

    def test_full_clean_as_the_admin_form_does(self):
        row = RedeemConfig(project=PROJECTS[0].id, code="23456 7", enabled=True)
        with self.assertRaises(ValidationError) as ctx:
            row.full_clean()
        self.assertIn("code", ctx.exception.message_dict)

    def test_a_good_code_is_stored_normalized(self):
        row = RedeemConfig.objects.create(project=PROJECTS[0].id, code=" 98-765 ", enabled=True)
        row.refresh_from_db()
        self.assertEqual(row.code, "98765")

    def test_updating_to_a_bad_code_is_refused_and_keeps_the_old_one(self):
        row = RedeemConfig.objects.create(project=PROJECTS[0].id, code="98765", enabled=True)
        row.code = "987650"
        with self.assertRaises(ValidationError):
            row.save()
        self.assertEqual(RedeemConfig.objects.get(pk=row.pk).code, "98765")


class EnvRuleTests(TestCase):
    def test_a_bad_env_code_is_ignored_not_served(self):
        p = PROJECTS[0]
        for code in ("123456789012", "10101", "ABCDE"):
            with self.subTest(code=code), override_settings(**{f"{p.id}_REDEEM_CODE": code, f"{p.id}_REDEEM_ENABLED": True}):
                with self.assertLogs("redeem_codes.models", level="ERROR"):
                    self.assertEqual(current_config(p), ("", True))

    def test_a_good_env_code_is_served(self):
        p = PROJECTS[0]
        with override_settings(**{f"{p.id}_REDEEM_CODE": "98-765", f"{p.id}_REDEEM_ENABLED": True}):
            self.assertEqual(current_config(p), ("98-765", True))

    def test_the_startup_check_flags_a_bad_env_code(self):
        p = PROJECTS[0]
        with override_settings(**{f"{p.id}_REDEEM_CODE": "123456789012"}):
            errors = redeem_env_codes_follow_the_rule(None)
        self.assertEqual([e.id for e in errors], ["redeem_codes.E001"])
        self.assertIn(f"{p.id}_REDEEM_CODE", errors[0].msg)

    def test_the_startup_check_is_clean_for_the_real_settings(self):
        self.assertEqual(redeem_env_codes_follow_the_rule(None), [])

    def test_manage_py_check_fails_on_a_bad_env_code(self):
        from django.core.management.base import SystemCheckError
        p = PROJECTS[0]
        with override_settings(**{f"{p.id}_REDEEM_CODE": "123456789012"}):
            with self.assertRaises(SystemCheckError):
                call_command("check")


class EnvFilesTests(SimpleTestCase):
    """The env files shipped with the repo must hold only valid codes (skipped when a file is missing)."""

    def _codes(self, name):
        path = REPO / name
        if not path.exists():
            self.skipTest(f"{name} is not present")
        text = path.read_text(encoding="utf-8")
        return {m.group(1): m.group(2).strip() for m in re.finditer(r"^(\w+)_REDEEM_CODE=(.*)$", text, flags=re.M)}

    def _check(self, name):
        codes = self._codes(name)
        for project, code in codes.items():
            with self.subTest(project=project):
                self.assertRegex(code, r"^[2-9]{1,5}$", f"{project} in {name}")
        self.assertEqual(len(set(codes.values())), len(codes), "two projects share a code")

    def test_example_env(self):
        self._check("example.env")

    def test_local_env(self):
        self._check(".env")
