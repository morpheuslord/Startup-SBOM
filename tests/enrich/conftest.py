"""Fixtures for the enrich tests: one shared scan of the :mod:`enrichdata` rootfs."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "report"))

from enrichdata import FIXTURES, OPTIONS, ROOT

from fsbuilder import build_dir
from startup_sbom.models import Report
from startup_sbom.pipeline import scan


@pytest.fixture(scope="session")
def rootfs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_dir(tmp_path_factory.mktemp("enrich") / "root", ROOT)


@pytest.fixture(scope="session")
def scanned(rootfs: Path) -> Report:
    """The scan of :data:`ROOT` (shared; tests must copy before changing it)."""
    return scan(f"dir:{rootfs}", OPTIONS)


@pytest.fixture
def report(scanned: Report) -> Report:
    return scanned.model_copy(deep=True)


@pytest.fixture
def fixture_doc() -> Callable[[str], dict[str, Any]]:
    def load(name: str) -> dict[str, Any]:
        doc: dict[str, Any] = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
        return doc

    return load
