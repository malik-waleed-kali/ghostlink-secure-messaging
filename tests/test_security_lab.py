"""Runs the Security Lab. Every lab test must pass; a failure means a defense did not hold."""

import pytest

from ghostlink.security.lab import run_all


@pytest.mark.network
def test_every_security_lab_test_passes() -> None:
    results = run_all()
    assert len(results) == 10
    failures = [f"{r.number}. {r.name}: {r.detail}" for r in results if not r.passed]
    assert not failures, "\n".join(failures)
