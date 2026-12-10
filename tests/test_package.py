import importlib

import pytest

from ghostlink import __version__

SUBPACKAGES = ["ghostlink.core", "ghostlink.ui", "ghostlink.database", "ghostlink.security"]


def test_version_is_a_string() -> None:
    assert isinstance(__version__, str)
    assert __version__


@pytest.mark.parametrize("module_name", SUBPACKAGES)
def test_subpackages_import(module_name: str) -> None:
    importlib.import_module(module_name)
