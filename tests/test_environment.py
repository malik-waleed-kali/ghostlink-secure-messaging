"""Runs the environment check as part of the test suite.

On CI this is the signal that TLS 1.3 with Ed25519 mutual authentication behaves as the
design requires on each platform in the matrix.
"""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENV_CHECK = ROOT / "scripts" / "env_check.py"


@pytest.mark.network
def test_environment_check_passes() -> None:
    # Fixed interpreter and a fixed in-repo script; no external input reaches the command.
    result = subprocess.run(  # noqa: S603
        [sys.executable, str(ENV_CHECK)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "All checks passed." in result.stdout
