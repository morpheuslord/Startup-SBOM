"""``startup-sbom rematch`` and ``scan --result-cache`` from the command line."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fsbuilder import Spec, build_dir, build_tar
from rematch.images import DEBIAN, comparable
from startup_sbom.cli import EXIT_OK, EXIT_POLICY, EXIT_USAGE, app, main
from startup_sbom.report.native import load_report

runner = CliRunner()
MakeTarget = Callable[[Spec, str], str]


@pytest.fixture(autouse=True)
def private_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cache = tmp_path / "cache"
    monkeypatch.setenv("STARTUP_SBOM_CACHE_DIR", str(cache))
    return cache


def _exit_code(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> int:
    """Run the console entry point (which maps exceptions to exit codes)."""
    monkeypatch.setattr(sys, "argv", ["startup-sbom", *argv])
    with pytest.raises(SystemExit) as done:
        main()
    return int(done.value.code or 0)


@pytest.fixture
def scanned(tmp_path: Path) -> Path:
    root = build_dir(tmp_path / "root", DEBIAN)
    out = tmp_path / "scan"
    result = runner.invoke(
        app, ["scan", f"dir:{root}", "--offline", "-q", "-f", "json", "-o", str(out)]
    )
    assert result.exit_code == EXIT_OK, result.output
    return out / "report.json"


def test_rematch_writes_every_requested_format(scanned: Path, tmp_path: Path) -> None:
    out = tmp_path / "re"
    args = ["rematch", str(scanned), "--offline", "-q", "-f", "json", "-f", "cyclonedx"]
    result = runner.invoke(app, [*args, "-f", "sarif", "-o", str(out)])
    assert result.exit_code == EXIT_OK, result.output
    for name in ("report.json", "sbom.cdx.json", "results.sarif"):
        assert (out / name).stat().st_size > 0
    assert comparable(load_report(out / "report.json")) == comparable(load_report(scanned))


def test_rematch_to_stdout(scanned: Path) -> None:
    result = runner.invoke(app, ["rematch", str(scanned), "--offline", "-f", "json", "-o", "-"])
    assert result.exit_code == EXIT_OK, result.output
    data = json.loads(result.stdout)
    assert data["inventory"]["scan_id"] == json.loads(scanned.read_text())["metadata"]["scan_id"]


def test_rematch_console_summary(scanned: Path) -> None:
    result = runner.invoke(app, ["rematch", str(scanned), "--offline", "--sources", "none"])
    assert result.exit_code == EXIT_OK, result.output
    assert "openssh-server" in result.stdout or "packages" in result.stdout.lower()


def test_rematch_fail_on(scanned: Path, tmp_path: Path) -> None:
    report = json.loads(scanned.read_text())
    report["vulnerabilities"] = []
    edited = tmp_path / "edited.json"
    edited.write_text(json.dumps(report))
    result = runner.invoke(
        app, ["rematch", str(edited), "--offline", "-q", "--sources", "none", "--fail-on", "low"]
    )
    assert result.exit_code == EXIT_OK  # nothing matched, nothing to fail on
    assert runner.invoke(app, ["rematch", str(scanned), "-q", "--fail-on", "nope"]).exit_code == 2


def test_rematch_fail_on_findings(
    scanned: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from startup_sbom.models import Severity, Vulnerability

    def one(ctx: object, packages: list[object], http: object) -> list[Vulnerability]:
        return [
            Vulnerability(
                id="CVE-2099-0001",
                package=str(getattr(packages[0], "id", "")),
                package_name="x",
                installed_version="1",
                severity=Severity.HIGH,
            )
        ]

    monkeypatch.setattr("startup_sbom.vulns.match_vulnerabilities", one)
    result = runner.invoke(app, ["rematch", str(scanned), "--offline", "-q", "--fail-on", "high"])
    assert result.exit_code == EXIT_POLICY, result.output


@pytest.mark.parametrize(
    "content",
    [
        None,  # missing file
        b"",
        b"not json at all",
        b"[1, 2, 3]",
        b'{"metadata": "garbage"}',
        b'{"metadata": {"schema_version": "1.0"}}',
        b"[" * 100_000 + b"]" * 100_000,
    ],
    ids=["missing", "empty", "text", "list", "bad-metadata", "old-schema", "deep"],
)
def test_bad_reports_are_usage_errors(
    content: bytes | None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "report.json"
    if content is not None:
        path.write_bytes(content)
    assert _exit_code(["rematch", str(path), "--offline", "-q"], monkeypatch) == EXIT_USAGE


def test_directory_as_report_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _exit_code(["rematch", str(tmp_path), "--offline", "-q"], monkeypatch) == EXIT_USAGE


def test_report_without_inventory_is_a_usage_error(
    scanned: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    data = json.loads(scanned.read_text())
    del data["inventory"]
    old = tmp_path / "old.json"
    old.write_text(json.dumps(data))
    assert _exit_code(["rematch", str(old), "--offline", "-q"], monkeypatch) == EXIT_USAGE
    assert "no inventory" in capsys.readouterr().err


def test_rematch_rejects_bad_options(scanned: Path) -> None:
    assert runner.invoke(app, ["rematch", str(scanned), "--sources", "bogus"]).exit_code == 2
    one_format = runner.invoke(app, ["rematch", str(scanned), "-o", "-"])
    assert one_format.exit_code == 2


def test_scan_result_cache_flag(tmp_path: Path, private_cache: Path) -> None:
    tar = build_tar(tmp_path / "img.tar", DEBIAN)
    args = ["scan", f"tar:{tar}", "--offline", "-q", "--result-cache", "-f", "json"]
    first = runner.invoke(app, [*args, "-o", str(tmp_path / "a")])
    assert first.exit_code == EXIT_OK, first.output
    assert list((private_cache / "results").glob("*/*.json"))
    second = runner.invoke(app, [*args, "-o", str(tmp_path / "b")])
    assert second.exit_code == EXIT_OK, second.output
    a = load_report(tmp_path / "a" / "report.json")
    b = load_report(tmp_path / "b" / "report.json")
    assert b.inventory is not None
    assert b.inventory.scan_id == a.metadata.scan_id
    assert comparable(a) == comparable(b)


def test_schema_documents_the_inventory() -> None:
    result = runner.invoke(app, ["schema"])
    assert result.exit_code == EXIT_OK
    schema = json.loads(result.stdout)
    assert "inventory" in schema["properties"]
    assert {"Inventory", "SupplyChainInventory"} <= set(schema["$defs"])
    inventory = schema["$defs"]["SupplyChainInventory"]["properties"]
    assert {"findings", "vendors", "file_owners", "paths"} <= set(inventory)


# --------------------------------------------------------------------------- with diff, profiles
def _new_advisory(monkeypatch: pytest.MonkeyPatch) -> None:
    from startup_sbom.models import Severity, Vulnerability

    def one(ctx: object, packages: list[object], http: object) -> list[Vulnerability]:
        ssh = next(p for p in packages if getattr(p, "name", "") == "openssh-server")
        return [
            Vulnerability(
                id="CVE-2099-0007",
                package=str(getattr(ssh, "id", "")),
                package_name="openssh-server",
                installed_version="1",
                severity=Severity.HIGH,
                sources=["osv"],
            )
        ]

    monkeypatch.setattr("startup_sbom.vulns.match_vulnerabilities", one)


def test_diff_of_a_scan_and_its_rematch(
    scanned: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    same = tmp_path / "same"
    args = ["rematch", str(scanned), "--offline", "-q", "-f", "json"]
    assert runner.invoke(app, [*args, "-o", str(same)]).exit_code == EXIT_OK
    result = runner.invoke(
        app, ["diff", str(scanned), str(same / "report.json"), "--fail-on-new", "low"]
    )
    assert result.exit_code == EXIT_OK, result.output
    _new_advisory(monkeypatch)
    later = tmp_path / "later"
    assert runner.invoke(app, [*args, "-o", str(later)]).exit_code == EXIT_OK
    result = runner.invoke(
        app,
        ["diff", str(scanned), str(later / "report.json"), "-f", "json", "--fail-on-new", "high"],
    )
    assert result.exit_code == EXIT_POLICY, result.output
    assert "CVE-2099-0007" in result.stdout


def test_rematch_writes_conformance_results(scanned: Path, tmp_path: Path) -> None:
    out = tmp_path / "conf"
    result = runner.invoke(
        app,
        ["rematch", str(scanned), "--offline", "-q", "-f", "cyclonedx", "--profile", "ntia",
         "-o", str(out)],
    )  # fmt: skip
    assert result.exit_code == EXIT_OK, result.output
    assert (out / "conformance.json").stat().st_size > 0
    bad = runner.invoke(app, ["rematch", str(scanned), "--profile-strict"])
    assert bad.exit_code == 2
