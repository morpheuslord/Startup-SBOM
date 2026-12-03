"""Fixtures for rematch and result-cache tests.  Nothing here opens a socket."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from fsbuilder import Spec, build_dir, build_tar
from rematch.images import frozen_intel, http_for
from startup_sbom.context import ScanOptions
from startup_sbom.net import HttpClient
from vulns.helpers import Router


@pytest.fixture
def make_target(tmp_path: Path) -> Callable[[Spec, str], str]:
    """Build ``spec`` as a directory (``dir``) or a rootfs tarball (``tar``) target."""
    counter = iter(range(1_000_000))

    def _make(spec: Spec, kind: str = "dir") -> str:
        n = next(counter)
        if kind == "dir":
            return f"dir:{build_dir(tmp_path / f'root{n}', spec)}"
        return f"tar:{build_tar(tmp_path / f'root{n}.tar', spec)}"

    return _make


@pytest.fixture
def intel_cache(tmp_path: Path) -> Path:
    return tmp_path / "cache"


@pytest.fixture
def make_http(intel_cache: Path) -> Callable[..., HttpClient]:
    """A client over a frozen intel snapshot (or the given router), one shared cache."""
    make = http_for(intel_cache)

    def _make(router: Router | None = None) -> HttpClient:
        return make(router or frozen_intel())

    return _make


@pytest.fixture
def options(intel_cache: Path) -> ScanOptions:
    """Online matching with every enrichment on, against the frozen snapshot."""
    return ScanOptions(cache_dir=intel_cache, vuln_sources=("osv",), epss=True, kev=True)
