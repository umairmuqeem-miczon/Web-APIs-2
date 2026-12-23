"""Test registry: the real projects plus four sample ones, so the engine is fully tested however many are registered.

Test modules import PROJECTS, setUpModule and tearDownModule from here; the samples exist only while a module runs.
"""

from unittest.mock import patch

from django.test import override_settings

from redeem_codes import projects

SAMPLE_PROJECTS = tuple(
    projects.Project(id=f"TST0000{n}", slug=f"tst{n}", scheme=f"TST{n}", name=f"Sample project {n}") for n in range(1, 5)
)
PROJECTS = projects.PROJECTS + SAMPLE_PROJECTS

_registry = patch.object(projects, "PROJECTS", PROJECTS)
_urls = override_settings(ROOT_URLCONF="redeem_codes.testing_urls")


def setUpModule():
    _registry.start()
    _urls.enable()


def tearDownModule():
    _urls.disable()
    _registry.stop()
