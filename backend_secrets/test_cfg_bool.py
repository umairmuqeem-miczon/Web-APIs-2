"""cfg_bool coerces a stored text value to a real bool, store-first, and falls back to the default on a store miss."""
from unittest.mock import patch

from django.test import SimpleTestCase

from backend_secrets.conf import cfg_bool


def _store(value):
    """Patch the store read that cfg()/cfg_bool() ultimately call."""
    return patch("backend_secrets.conf.get_secret", return_value=value)


class CfgBoolTests(SimpleTestCase):
    def test_truthy_strings_from_store(self):
        for v in ("true", "True", "1", "yes", "on", "enforce"):
            with _store(v):
                self.assertIs(cfg_bool("K", project_key="P", default=False), True, v)

    def test_falsy_strings_from_store(self):
        for v in ("false", "0", "no", "off", "monitor", ""):
            with _store(v):
                self.assertIs(cfg_bool("K", project_key="P", default=True), False, v)

    def test_real_bool_from_store(self):
        with _store(True):
            self.assertIs(cfg_bool("K", project_key="P", default=False), True)

    def test_unrecognised_value_falls_back_to_default(self):
        with _store("maybe"):
            self.assertIs(cfg_bool("K", project_key="P", default=True), True)
            self.assertIs(cfg_bool("K", project_key="P", default=False), False)

    def test_store_miss_uses_default(self):
        with _store(None):
            self.assertIs(cfg_bool("UNSET_KEY_XYZ", project_key="P", default=True), True)
            self.assertIs(cfg_bool("UNSET_KEY_XYZ", project_key="P", default=False), False)
