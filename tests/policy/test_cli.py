"""`scan --policy/--exceptions`, `policy check` and `policy fields`: wiring and exit codes."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from policydata import CHAIN_SSHD, SSHD_6387
from typer.testing import CliRunner

from startup_sbom import cli
from startup_sbom.models import Report
from startup_sbom.policy.findings import Vocabulary
from startup_sbom.report import render

runner = CliRunner()
BASE = ["--sources", "none", "--no-eol", "--no-epss", "--no-kev", "--no-language-packages"]
KEV_RULE = """\
version: 1
rules:
  - id: no-kev-reachable-root
    when: { kev: true, reachable: true, chain_reaches: [root] }
    action: fail
"""


def exceptions_yaml(*matches: str, expires: str = "2099-12-31") -> str:
    items = "".join(
        f"  - match: {m}\n    reason: accepted\n    owner: team\n"
        f"    approved_by: lead\n    expires: {expires}\n"
        for m in matches
    )
    return "version: 1\nexceptions:\n" + items


@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "root"
    (r / "etc").mkdir(parents=True)
    (r / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    return r


@pytest.fixture
def saved(report: Report, tmp_path: Path) -> Path:
    path = tmp_path / "report.json"
    path.write_text(render(report, "json"), encoding="utf-8")
    return path


# --------------------------------------------------------------------- policy fields
def test_policy_fields_prints_the_vocabulary() -> None:
    result = runner.invoke(cli.app, ["policy", "fields"])
    assert result.exit_code == 0
    assert result.stdout == Vocabulary.markdown()


# --------------------------------------------------------------------- scan
def test_scan_with_policy_and_exceptions_writes_results(
    root: Path, tmp_path: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    pol = write("p.yaml", KEV_RULE)
    excs = write("e.yaml", exceptions_yaml("{ vuln: CVE-2099-0001 }"))
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app,
        ["scan", f"dir:{root}", *BASE, "-q", "--no-live", "-f", "json", "-f", "sarif",
         "-o", str(out), "--policy", str(pol), "--exceptions", str(excs)],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    doc = json.loads((out / "report.json").read_text())
    assert doc["policy"]["verdict"] == "warn"  # the exception matches nothing
    assert doc["policy"]["policy_file"] == str(pol)
    assert len(doc["policy"]["policy_sha256"]) == 64
    assert "matches no finding" in result.stderr
    sarif = json.loads((out / "results.sarif").read_text())
    assert sarif["runs"][0]["properties"]["policy"]["verdict"] == "warn"


def test_scan_without_policy_has_null_policy(root: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app, ["scan", f"dir:{root}", *BASE, "-q", "--no-live", "-f", "json", "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert json.loads((out / "report.json").read_text())["policy"] is None


@pytest.mark.parametrize(
    ("exceptions", "message"),
    [
        ("version: 1\nexceptions:\n  - match: {}\n", "exceptions file"),
        ("not: [valid", "not valid YAML"),
        ("version: 1\nexceptions:\n  - match: { vuln: X }\n    reason: r\n", "owner"),
    ],
)
def test_scan_malformed_exceptions_exit_1_before_scanning(
    root: Path,
    tmp_path: Path,
    write: Callable[[str, str | bytes], Path],
    exceptions: str,
    message: str,
) -> None:
    excs = write("e.yaml", exceptions)
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app,
        ["scan", f"dir:{root}", *BASE, "--no-live", "-f", "json", "-o", str(out),
         "--exceptions", str(excs)],
    )  # fmt: skip
    assert result.exit_code == 1
    assert message in result.stderr
    assert not out.exists()  # failed before the scan wrote anything


def test_scan_missing_exceptions_file_exit_1(root: Path, tmp_path: Path) -> None:
    result = runner.invoke(
        cli.app,
        ["scan", f"dir:{root}", *BASE, "-q", "--exceptions", str(tmp_path / "nope.yaml")],
    )
    assert result.exit_code == 1
    assert "cannot open exceptions file" in result.stderr


def test_scan_malformed_policy_exit_2(
    root: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    pol = write("p.yaml", KEV_RULE.replace("kev: true", "kevv: true"))
    result = runner.invoke(cli.app, ["scan", f"dir:{root}", *BASE, "-q", "--policy", str(pol)])
    assert result.exit_code == 2
    assert "unknown field 'kevv'" in result.stderr


def test_scan_expired_exception_writes_reports_then_exits_1(
    root: Path, tmp_path: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    excs = write("e.yaml", exceptions_yaml("{ vuln: CVE-2024-6387 }", expires="2001-01-01"))
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app,
        ["scan", f"dir:{root}", *BASE, "-q", "--no-live", "-f", "json", "-f", "markdown",
         "-o", str(out), "--exceptions", str(excs)],
    )  # fmt: skip
    assert result.exit_code == 1
    assert "expired on 2001-01-01" in result.stderr  # printed even with --quiet
    doc = json.loads((out / "report.json").read_text())
    assert doc["policy"]["verdict"] == "fail"
    assert doc["policy"]["expired"][0]["match"]["vuln"] == "CVE-2024-6387"
    assert "### Expired exceptions" in (out / "report.md").read_text()


def test_scan_to_stdout_with_policy(root: Path, write: Callable[[str, str | bytes], Path]) -> None:
    pol = write("p.yaml", KEV_RULE)
    result = runner.invoke(
        cli.app, ["scan", f"dir:{root}", *BASE, "-f", "json", "-o", "-", "--policy", str(pol)]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["policy"]["verdict"] == "pass"


# --------------------------------------------------------------------- policy check
def test_check_fails_on_a_rule(saved: Path, write: Callable[[str, str | bytes], Path]) -> None:
    pol = write("p.yaml", KEV_RULE)
    result = runner.invoke(cli.app, ["policy", "check", str(saved), "--policy", str(pol)])
    assert result.exit_code == 1
    assert f"rule no-kev-reachable-root (fail) matched 2 finding(s): {SSHD_6387}" in result.stderr
    assert "Verdict: FAIL" in result.stdout


def test_check_passes_when_findings_are_accepted(
    saved: Path, tmp_path: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    pol = write("p.yaml", KEV_RULE)
    excs = write("e.yaml", exceptions_yaml("{ vuln: CVE-2024-6387 }", f"{{ id: {CHAIN_SSHD} }}"))
    out = tmp_path / "re"
    result = runner.invoke(
        cli.app,
        ["policy", "check", str(saved), "--policy", str(pol), "--exceptions", str(excs),
         "-f", "sarif", "-f", "markdown", "-o", str(out)],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    sarif = json.loads((out / "results.sarif").read_text())
    assert any("suppressions" in r for r in sarif["runs"][0]["results"])
    assert "### Accepted risk" in (out / "report.md").read_text()


def test_check_fail_on_honours_exceptions(
    saved: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    assert (
        runner.invoke(cli.app, ["policy", "check", str(saved), "--fail-on", "act"]).exit_code == 1
    )
    excs = write("e.yaml", exceptions_yaml("{ vuln: CVE-2024-6387 }"))
    result = runner.invoke(
        cli.app, ["policy", "check", str(saved), "--fail-on", "act", "--exceptions", str(excs)]
    )
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize(
    ("args", "code", "message"),
    [
        (["--fail-on", "act", "-f", "nope"], 2, "unknown format"),
        ([], 2, "give --policy, --exceptions and/or --fail-on"),
        (["--fail-on", "sometimes"], 2, "sometimes"),
    ],
)
def test_check_usage_errors(saved: Path, args: list[str], code: int, message: str) -> None:
    result = runner.invoke(cli.app, ["policy", "check", str(saved), *args])
    assert result.exit_code == code
    assert message in result.output + result.stderr


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "cannot open"),
        ("{not json", "not valid JSON"),
        ('{"hello": 1}', "not a startup-sbom report"),
        ('{"metadata": {"schema_version": "9.0"}}', "uses report schema 9.0"),
        ("[]", "not a startup-sbom report"),
    ],
)
def test_check_bad_report_exit_2(tmp_path: Path, content: str | None, message: str) -> None:
    path = tmp_path / "report.json"
    if content is not None:
        path.write_text(content)
    result = runner.invoke(cli.app, ["policy", "check", str(path), "--fail-on", "high"])
    assert result.exit_code == 2
    assert message in result.stderr


def test_check_malformed_exceptions_exit_1(
    saved: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    excs = write("e.yaml", "version: 1\nexceptions: nope\n")
    result = runner.invoke(cli.app, ["policy", "check", str(saved), "--exceptions", str(excs)])
    assert result.exit_code == 1
    assert "exceptions file" in result.stderr


def test_main_maps_input_errors_to_exit_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import sys

    missing = str(tmp_path / "a.json")
    monkeypatch.setattr(
        sys, "argv", ["startup-sbom", "policy", "check", missing, "--fail-on", "low"]
    )
    with pytest.raises(SystemExit) as info:
        cli.main()
    assert info.value.code == 2


def test_main_returns_the_gate_exit_code(
    monkeypatch: pytest.MonkeyPatch, saved: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    """The console script must exit 1 when the gate fails (click returns, not raises, it)."""
    import sys

    excs = str(write("e.yaml", exceptions_yaml("{ vuln: CVE-2099-1 }")))
    for args, code in [(["--fail-on", "act"], 1), (["--fail-on", "none", "--exceptions", excs], 0)]:
        monkeypatch.setattr(sys, "argv", ["startup-sbom", "policy", "check", str(saved), *args])
        with pytest.raises(SystemExit) as info:
            cli.main()
        assert info.value.code == code, args


# --------------------------------------------------------------------- rematch
def _scanned(root: Path, tmp_path: Path) -> Path:
    out = tmp_path / "scan"
    args = ["scan", f"dir:{root}", *BASE, "-q", "--no-live", "-f", "json", "-o", str(out)]
    assert runner.invoke(cli.app, args).exit_code == 0
    return out / "report.json"


def _rematch_base() -> list[str]:
    return [a for a in BASE if a != "--no-language-packages"]


def test_rematch_re_gates_a_stored_report(
    root: Path, tmp_path: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    stored = _scanned(root, tmp_path)
    pol = write("p.yaml", KEV_RULE)
    excs = write("e.yaml", exceptions_yaml("{ vuln: CVE-2099-0001 }"))
    out = tmp_path / "re"
    result = runner.invoke(
        cli.app,
        ["rematch", str(stored), *_rematch_base(), "-q", "-f", "json", "-o", str(out),
         "--policy", str(pol), "--exceptions", str(excs)],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    doc = json.loads((out / "report.json").read_text())
    assert doc["policy"]["verdict"] == "warn"
    assert "matches no finding" in result.stderr
    assert json.loads(stored.read_text())["policy"] is None  # the input is never changed


def test_rematch_expired_exception_exits_1(
    root: Path, tmp_path: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    stored = _scanned(root, tmp_path)
    excs = write("e.yaml", exceptions_yaml("{ vuln: CVE-2024-6387 }", expires="2001-01-01"))
    result = runner.invoke(
        cli.app, ["rematch", str(stored), *_rematch_base(), "-q", "--exceptions", str(excs)]
    )
    assert result.exit_code == 1
    assert "expired on 2001-01-01" in result.stderr


def test_rematch_bad_policy_fails_before_any_work(
    root: Path, tmp_path: Path, write: Callable[[str, str | bytes], Path]
) -> None:
    stored = _scanned(root, tmp_path)
    pol = write("p.yaml", KEV_RULE.replace("kev: true", "kevv: true"))
    result = runner.invoke(cli.app, ["rematch", str(stored), "-q", "--policy", str(pol)])
    assert result.exit_code == 2
    assert "unknown field 'kevv'" in result.stderr
