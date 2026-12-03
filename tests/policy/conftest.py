"""Fixtures for policy and exception tests: the shared report fixture plus file writers."""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "report"))
sys.path.insert(0, str(Path(__file__).parent))

from policydata import EOL_ID
from reportdata import build_report

from startup_sbom.models import Report, Severity, SupplyChainFinding


@pytest.fixture
def report() -> Report:
    """The renderer fixture report plus an end-of-life distribution finding."""
    r = build_report()
    r.supply_chain.findings.append(
        SupplyChainFinding(
            id=EOL_ID,
            kind="eol_distro",
            severity=Severity.MEDIUM,
            subject="system",
            title="Distribution release is end-of-life: debian 10",
        )
    )
    return r


@pytest.fixture
def hostile_report() -> Report:
    return build_report(hostile=True)


@pytest.fixture
def write(tmp_path: Path) -> Callable[[str, str | bytes], Path]:
    """Write text or bytes to ``tmp_path/name`` and return the path."""

    def _write(name: str, content: str | bytes) -> Path:
        path = tmp_path / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    return _write
