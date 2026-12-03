"""The benchmark harness lives in ``bench/`` at the repository root, outside ``src``;
put the root on the path so ``import bench`` works, and reuse the report tests' data."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "report"))

from reportdata import build_report

from startup_sbom.models import Report


@pytest.fixture
def report() -> Report:
    return build_report()
