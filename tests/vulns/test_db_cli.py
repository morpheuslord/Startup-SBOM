"""``startup-sbom db update/export/import`` and the TLS flags, without sockets."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from startup_sbom.cli import app
from startup_sbom.net import HttpClient

runner = CliRunner()
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@pytest.fixture
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "cache"
    monkeypatch.setenv("STARTUP_SBOM_CACHE_DIR", str(path))
    monkeypatch.delenv("STARTUP_SBOM_CA_BUNDLE", raising=False)
    monkeypatch.delenv("STARTUP_SBOM_SYSTEM_TRUST", raising=False)
    return path


def _seed(cache: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"catalogVersion": "9", "vulnerabilities": []})

    HttpClient(cache_dir=cache, retries=0, transport=httpx.MockTransport(handler)).get(
        KEV_URL, ttl=60
    )


def test_export_then_import(cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _seed(cache)
    bundle = tmp_path / "intel.tar.zst"
    result = runner.invoke(app, ["db", "export", "--bundle", str(bundle)])
    assert result.exit_code == 0, result.output
    assert "www.cisa.gov: 1 entries" in result.output
    air = tmp_path / "air"
    monkeypatch.setenv("STARTUP_SBOM_CACHE_DIR", str(air))
    result = runner.invoke(app, ["db", "import", str(bundle)])
    assert result.exit_code == 0, result.output
    assert "imported 2 files" in result.output
    status = runner.invoke(app, ["db", "status"])
    assert "kev: cached: catalog 9" in status.output


def test_export_empty_cache_is_a_usage_error(cache: Path, tmp_path: Path) -> None:
    from startup_sbom.cli import main

    with pytest.raises(SystemExit) as exc:
        _run_main(main, ["db", "export", "--bundle", str(tmp_path / "x.tar.zst")])
    assert exc.value.code == 2


def test_import_bad_bundle_exit_code(cache: Path, tmp_path: Path) -> None:
    from startup_sbom.cli import main

    bad = tmp_path / "bad.tar.zst"
    bad.write_bytes(b"garbage")
    with pytest.raises(SystemExit) as exc:
        _run_main(main, ["db", "import", str(bad)])
    assert exc.value.code == 2
    with pytest.raises(SystemExit) as exc:
        _run_main(main, ["db", "import", str(tmp_path / "missing.tar.zst")])
    assert exc.value.code == 2


def test_import_sha256_mismatch(cache: Path, tmp_path: Path) -> None:
    _seed(cache)
    bundle = tmp_path / "b.tar.zst"
    assert runner.invoke(app, ["db", "export", "--bundle", str(bundle)]).exit_code == 0
    result = runner.invoke(app, ["db", "import", str(bundle), "--sha256", "0" * 64])
    assert result.exit_code != 0


def test_update_rejects_unknown_ecosystem(cache: Path) -> None:
    result = runner.invoke(app, ["db", "update", "--osv", "Debian,Nope"])
    assert result.exit_code == 2
    assert "unknown OSV ecosystem" in result.output


def test_update_passes_selection(cache: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake_update(http: HttpClient, **kw: Any) -> dict[str, str]:
        seen.update(kw, trust=http.trust)
        return {"kev": "ok"}

    monkeypatch.setattr("startup_sbom.vulns.update_feeds", fake_update)
    result = runner.invoke(app, ["db", "update", "--osv", "redistributable", "--eol", "--arch"])
    assert result.exit_code == 0, result.output
    assert "Chainguard" not in seen["osv"]
    assert "Debian" in seen["osv"]
    assert seen["eol"]
    assert seen["arch"]


@pytest.mark.parametrize("command", [["db", "update"], ["scan", "dir:/nonexistent"]])
def test_bad_ca_bundle_is_a_usage_error(cache: Path, tmp_path: Path, command: list[str]) -> None:
    bad = tmp_path / "ca.pem"
    bad.write_text("not a certificate")
    result = runner.invoke(app, [*command, "--ca-bundle", str(bad)])
    assert result.exit_code == 2
    assert "CA bundle" in result.output


def test_bad_ca_bundle_from_env(
    cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STARTUP_SBOM_CA_BUNDLE", str(tmp_path / "missing.pem"))
    result = runner.invoke(app, ["db", "update"])
    assert result.exit_code == 2


def _run_main(main: Any, argv: list[str]) -> None:
    import sys

    old = sys.argv
    sys.argv = ["startup-sbom", *argv]
    try:
        main()
    finally:
        sys.argv = old
