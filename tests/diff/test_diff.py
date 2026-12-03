"""`startup-sbom diff`: section logic on the fixture report and an end-to-end rootfs pair."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).parents[1] / "report"))

from reportdata import SSHD, SUDO, build_report

from startup_sbom import cli
from startup_sbom.diff.engine import ReportDiff, ReportDiffer
from startup_sbom.diff.render import (
    COMMENT_MARKER,
    MAX_MARKDOWN_CHARS,
    MAX_ROWS,
    render_json_diff,
    render_markdown_diff,
)
from startup_sbom.models import (
    Activation,
    ContainerInfo,
    ContainerMount,
    InitSystem,
    ListenAddress,
    Package,
    PackageType,
    Report,
    Service,
    Severity,
    SSVCDecision,
    SupplyChainFinding,
    Vulnerability,
    VulnStatus,
)
from startup_sbom.policy.documents import ExceptionsDocument
from startup_sbom.policy.engine import PolicyEngine
from startup_sbom.policy.gate import Gate
from startup_sbom.report import render

runner = CliRunner()


def diff(old: Report, new: Report) -> ReportDiff:
    return ReportDiffer(old, new).diff()


def bump_sshd(r: Report, version: str = "1:9.2p1-2+deb12u9") -> str:
    """Upgrade openssh-server in place (new purl, same identity) and return the new id."""
    new_id = SSHD.replace("1:9.2p1-2%2Bdeb12u3", version.replace("+", "%2B"))
    for p in r.packages:
        if p.id == SSHD:
            p.id, p.purl, p.version = new_id, new_id, version
    for v in r.vulnerabilities:
        if v.package == SSHD:
            v.package = new_id
    for t in r.threats:
        if t.package == SSHD:
            t.package = new_id
    for s in r.services:
        s.packages = [new_id if p == SSHD else p for p in s.packages]
    return new_id


# --------------------------------------------------------------------- basics
def test_identical_reports_have_an_empty_diff() -> None:
    d = diff(build_report(), build_report())
    assert d.empty
    assert set(d.counts().values()) == {0}
    text = render_markdown_diff(d)
    assert text.startswith(COMMENT_MARKER)
    assert "No changes between the two scans." in text


def test_json_round_trip() -> None:
    old = build_report()
    new = build_report()
    new.vulnerabilities = new.vulnerabilities[:1]
    d = diff(old, new)
    doc = json.loads(render_json_diff(d))
    assert doc["format"] == "startup-sbom-diff"
    assert doc["version"] == 1
    assert ReportDiff.model_validate(doc) == d
    assert doc["old"]["target"] == "/mnt/rootfs"


def test_package_version_bump_is_a_change_not_add_remove() -> None:
    old, new = build_report(), build_report()
    bump_sshd(new)
    d = diff(old, new)
    assert d.packages.added == []
    assert d.packages.removed == []
    [change] = d.packages.changed
    assert (change.name, change.old_version, change.new_version) == (
        "openssh-server",
        "1:9.2p1-2+deb12u3",
        "1:9.2p1-2+deb12u9",
    )
    assert d.vulnerabilities.new == []
    assert d.vulnerabilities.fixed == []
    assert d.vulnerabilities.ssvc_changes == []


def test_packages_added_and_removed() -> None:
    old, new = build_report(), build_report()
    new.packages = [p for p in new.packages if p.id != SUDO]
    new.packages.append(
        Package(id="pkg:deb/debian/curl@8.0?arch=amd64", type=PackageType.DEB, name="curl",
                version="8.0", purl="pkg:deb/debian/curl@8.0?arch=amd64")
    )  # fmt: skip
    d = diff(old, new)
    assert [p.name for p in d.packages.added] == ["curl"]
    assert [p.name for p in d.packages.removed] == ["sudo"]


def test_package_without_purl_uses_its_id() -> None:
    old, new = build_report(), build_report()
    new.packages.append(Package(id="local:thing", type=PackageType.GENERIC, name="t", version="1"))
    assert [p.id for p in diff(old, new).packages.added] == ["local:thing"]


# --------------------------------------------------------------------- vulnerabilities
def test_new_fixed_and_kev_vulnerabilities() -> None:
    old, new = build_report(), build_report()
    old.vulnerabilities = [v for v in old.vulnerabilities if v.id != "CVE-2023-7777"]
    new.vulnerabilities = [v for v in new.vulnerabilities if v.id != "CVE-2023-0001"]
    for v in old.vulnerabilities:
        if v.id == "CVE-2024-6387":
            v.kev = None
    d = diff(old, new)
    assert [v.id for v in d.vulnerabilities.new] == ["CVE-2023-7777"]
    assert d.vulnerabilities.new[0].ssvc == "Track*"
    assert d.vulnerabilities.new[0].severity == "high"
    assert [v.id for v in d.vulnerabilities.fixed] == ["CVE-2023-0001"]
    assert [v.id for v in d.vulnerabilities.kev_new] == ["CVE-2024-6387"]


def test_not_affected_and_fixed_vulns_are_not_new() -> None:
    old, new = build_report(), build_report()
    new.vulnerabilities.append(
        Vulnerability(id="CVE-2030-0001", package=SSHD, package_name="openssh-server",
                      installed_version="1", status=VulnStatus.FIXED, severity=Severity.CRITICAL)
    )  # fmt: skip
    assert diff(old, new).vulnerabilities.new == []


def test_ssvc_changes_and_escalation() -> None:
    old, new = build_report(), build_report()
    for t in new.threats:
        if t.vulnerability == "CVE-2023-7777" and t.ssvc is not None:
            t.ssvc.decision = SSVCDecision.ACT
        if t.vulnerability == "CVE-2024-6387" and t.ssvc is not None:
            t.ssvc.decision = SSVCDecision.ATTEND
    d = diff(old, new)
    changes = {c.vulnerability: c for c in d.vulnerabilities.ssvc_changes}
    assert (changes["CVE-2023-7777"].old, changes["CVE-2023-7777"].new) == ("Track*", "Act")
    assert changes["CVE-2023-7777"].escalated
    assert not changes["CVE-2024-6387"].escalated
    assert changes["CVE-2023-7777"].package_name == "sudo"


# --------------------------------------------------------------------- services
def test_services_newly_started_and_exposed() -> None:
    old, new = build_report(), build_report()
    for s in new.services:
        if s.id == "systemd:cron.service":
            s.activation = [Activation.SOCKET]
            s.listens = [ListenAddress(protocol="tcp", port=9000, source="cron.socket")]
    new.services.append(
        Service(id="systemd:new.service", name="new.service", init_system=InitSystem.SYSTEMD,
                activation=[Activation.BOOT])
    )  # fmt: skip
    d = diff(old, new)
    assert [s.id for s in d.services.newly_started] == [
        "systemd:cron.service",
        "systemd:new.service",
    ]
    assert [s.id for s in d.services.newly_exposed] == ["systemd:cron.service"]
    assert d.services.newly_exposed[0].listens == ["tcp *:9000"]
    back = diff(new, old)
    assert [s.id for s in back.services.no_longer_started] == [
        "systemd:cron.service",
        "systemd:new.service",
    ]
    assert [s.id for s in back.services.no_longer_exposed] == ["systemd:cron.service"]


def test_masked_service_is_not_started() -> None:
    old, new = build_report(), build_report()
    for s in new.services:
        if s.id == "systemd:ssh.service":
            s.masked = True
    d = diff(old, new)
    assert [s.id for s in d.services.no_longer_started] == ["systemd:ssh.service"]
    assert d.services.newly_started == []


# --------------------------------------------------------------------- hardening
def test_service_hardening_regressions() -> None:
    old, new = build_report(), build_report()
    o = next(s for s in old.services if s.id == "systemd:ssh.service").hardening
    n = next(s for s in new.services if s.id == "systemd:ssh.service").hardening
    o.user, o.no_new_privileges, o.private_tmp = "sshd", True, True
    o.protect_system, o.capability_bounding_set = "strict", ["CAP_NET_BIND_SERVICE"]
    o.ambient_capabilities, o.exposure = [], 3.0
    n.capability_bounding_set = None
    n.ambient_capabilities = ["CAP_SYS_ADMIN"]
    regs = {(r.subject, r.field): (r.old, r.new) for r in diff(old, new).hardening_regressions}
    sid = "systemd:ssh.service"
    assert regs[(sid, "user")] == ("sshd", "root")
    assert regs[(sid, "no_new_privileges")] == ("true", "false")
    assert regs[(sid, "private_tmp")] == ("true", "false")
    assert regs[(sid, "protect_system")] == ("strict", "unset")
    assert regs[(sid, "capability_bounding_set")] == ("limited", "all")
    assert regs[(sid, "ambient_capabilities")] == ("", "+CAP_SYS_ADMIN")
    assert regs[(sid, "exposure")] == ("3.0", "9.6")
    assert diff(new, new.model_copy(deep=True)).hardening_regressions == []


def test_capability_set_growth_and_small_exposure_noise() -> None:
    old, new = build_report(), build_report()
    o = next(s for s in old.services if s.id == "systemd:ssh.service").hardening
    n = next(s for s in new.services if s.id == "systemd:ssh.service").hardening
    o.capability_bounding_set = ["CAP_A"]
    n.capability_bounding_set = ["CAP_A", "CAP_B"]
    o.exposure, n.exposure = 9.58, 9.6  # below the reporting step
    regs = diff(old, new).hardening_regressions
    assert [(r.field, r.new) for r in regs] == [("capability_bounding_set", "+CAP_B")]


def test_container_and_binary_regressions() -> None:
    old, new = build_report(container=True), build_report(container=True)
    assert new.container is not None
    assert old.container is not None
    old.container.readonly_rootfs = True
    new.container.privileged = True
    new.container.cap_add = ["SYS_ADMIN"]
    new.container.pid_mode = "host"
    new.container.mounts = [ContainerMount(destination="/var/run/docker.sock", engine_socket=True)]
    for b in new.binaries:
        if b.path == "/usr/sbin/sshd":
            b.capabilities = ["cap_net_raw+ep"]
    from startup_sbom.models import Binary

    new.binaries.append(Binary(path="/usr/local/bin/x", setgid=True))
    regs = {(r.subject, r.field): r.new for r in diff(old, new).hardening_regressions}
    assert regs[("container", "privileged")] == "true"
    assert regs[("container", "readonly_rootfs")] == "false"
    assert regs[("container", "cap_add")] == "+SYS_ADMIN"
    assert regs[("container", "pid_mode")] == "host"
    assert regs[("container", "engine_socket_mount")] == "/var/run/docker.sock"
    assert regs[("/usr/sbin/sshd", "capabilities")] == "+cap_net_raw+ep"
    assert regs[("/usr/local/bin/x", "setgid")] == "true"
    assert ("/usr/bin/sudo", "setuid") not in regs  # already setuid before


def test_container_appearing_counts_from_defaults() -> None:
    old, new = build_report(), build_report(container=True)
    assert new.container is not None
    new.container = ContainerInfo(privileged=True)
    regs = diff(old, new).hardening_regressions
    assert [(r.subject, r.field) for r in regs] == [("container", "privileged")]
    assert diff(new, old).hardening_regressions == []  # container gone: nothing to regress


# --------------------------------------------------------------------- chains and provenance
def test_chains_new_and_removed_by_stable_id() -> None:
    old, new = build_report(), build_report()
    new.attack_chains = [c for c in new.attack_chains if c.id != "AC-0001"]
    extra = new.attack_chains[0].model_copy(update={"id": "chain-feedfacecafe", "score": 99.0})
    new.attack_chains.append(extra)
    d = diff(old, new)
    assert [c.id for c in d.attack_chains.new] == ["chain-feedfacecafe"]
    assert [c.id for c in d.attack_chains.removed] == ["AC-0001"]
    assert d.attack_chains.new[0].steps == ["remote -> root: regreSSHion"]


def test_chains_sorted_by_score() -> None:
    old, new = build_report(), build_report()
    old.attack_chains = []
    assert [c.id for c in diff(old, new).attack_chains.new] == ["AC-0002", "AC-0001"]


def test_provenance_changes() -> None:
    old, new = build_report(), build_report()
    bump_sshd(new)
    new.supply_chain.findings.append(
        SupplyChainFinding(id="SC-NEW", kind="unsigned_package", severity=Severity.HIGH,
                           subject=new.packages[0].id, title="Unsigned package")
    )  # fmt: skip
    new.supply_chain.findings = [f for f in new.supply_chain.findings if f.id != "SC-0002"]
    for p in old.packages:
        if p.name == "nginx":
            p.signed = True
        if p.name == "libssl3":
            p.repository = "http://deb.debian.org/debian bookworm/main"
    for p in new.packages:
        if p.name == "nginx":
            p.signed = False
        if p.name == "libssl3":
            p.repository = "http://evil.example/debian bookworm/main"
    d = diff(old, new)
    assert [f.id for f in d.provenance.new_findings] == ["SC-NEW"]
    assert [f.id for f in d.provenance.resolved_findings] == ["SC-0002"]
    fields = {(r.subject, r.field) for r in d.provenance.packages}
    assert fields == {("nginx", "signed"), ("libssl3", "repository")}


def test_supply_chain_finding_survives_a_version_bump() -> None:
    old, new = build_report(), build_report()
    for r in (old, new):
        r.supply_chain.findings.append(
            SupplyChainFinding(id=f"SC-{r is new}", kind="unsigned_package",
                               severity=Severity.HIGH, subject=SSHD, title="Unsigned")
        )  # fmt: skip
    new_id = bump_sshd(new)
    new.supply_chain.findings[-1].subject = new_id
    assert diff(old, new).provenance.new_findings == []


# --------------------------------------------------------------------- --fail-on-new
def test_fail_on_new_only_counts_new_findings() -> None:
    old, new = build_report(), build_report()
    differ = ReportDiffer(old, new)
    for level in ("low", "critical", "act", "attend"):
        assert not Gate(level).reached(
            new,
            vulnerabilities=differ.new_vulnerabilities(),
            threats=differ.new_or_escalated_threats(),
        )
    old.vulnerabilities = [v for v in old.vulnerabilities if v.id != "CVE-2024-3094"]
    old.threats = [t for t in old.threats if t.vulnerability != "CVE-2024-3094"]
    differ = ReportDiffer(old, new)
    new_vulns = differ.new_vulnerabilities()
    assert [v.id for v in new_vulns] == ["CVE-2024-3094"]
    assert Gate("critical").reached(new, vulnerabilities=new_vulns, threats=[])
    assert Gate("attend").reached(
        new, vulnerabilities=[], threats=differ.new_or_escalated_threats()
    )
    assert not Gate("act").reached(
        new, vulnerabilities=[], threats=differ.new_or_escalated_threats()
    )


def test_fail_on_new_ignores_accepted_risk() -> None:
    old, new = build_report(), build_report()
    old.vulnerabilities = [v for v in old.vulnerabilities if v.id != "CVE-2024-3094"]
    old.threats = [t for t in old.threats if t.vulnerability != "CVE-2024-3094"]
    PolicyEngine(
        None,
        ExceptionsDocument.from_text(
            "version: 1\nexceptions:\n  - match: { vuln: CVE-2024-3094 }\n    reason: r\n"
            "    owner: o\n    approved_by: a\n    expires: 2099-01-01\n"
        ),
    ).apply(new)
    differ = ReportDiffer(old, new)
    assert not Gate("critical").reached(new, vulnerabilities=differ.new_vulnerabilities())
    d = differ.diff()
    assert d.vulnerabilities.new[0].accepted
    assert "(accepted risk)" in render_markdown_diff(d)


# --------------------------------------------------------------------- Markdown
def test_markdown_escapes_hostile_names() -> None:
    old = build_report()
    old.services, old.packages, old.attack_chains = [], [], []
    new = build_report(hostile=True)
    text = render_markdown_diff(diff(old, new))
    assert text.startswith(COMMENT_MARKER + "\n")
    assert "<script>" not in text
    assert "@\u200b" in text or "@" not in text.replace(COMMENT_MARKER, "")
    assert "\n| systemd:nginx.service" in text
    for line in text.splitlines():
        if line.startswith("|"):
            assert line.endswith("|"), line  # newlines in names never break a table row


def test_markdown_section_order_and_row_cap() -> None:
    old, new = build_report(), build_report()
    old.attack_chains = []
    base = new.packages[0]
    new.packages += [
        base.model_copy(update={"id": f"pkg:deb/debian/p{i}@1", "purl": f"pkg:deb/debian/p{i}@1",
                                "name": f"p{i}"})
        for i in range(MAX_ROWS + 7)
    ]  # fmt: skip
    text = render_markdown_diff(diff(old, new))
    assert text.index("### New attack chains (2)") < text.index("Packages added")
    assert "<details><summary>Packages added (57)</summary>" in text
    assert "_7 more in diff.json._" in text


def test_markdown_is_capped_for_comments(monkeypatch: pytest.MonkeyPatch) -> None:
    import startup_sbom.diff.render as render_mod

    monkeypatch.setattr(render_mod, "MAX_MARKDOWN_CHARS", 600)
    old, new = build_report(), build_report()
    old.attack_chains, old.vulnerabilities = [], []
    text = render_markdown_diff(diff(old, new))
    assert len(text) <= 600 + 100
    assert text.rstrip().endswith("see diff.json for everything._")
    assert MAX_MARKDOWN_CHARS < 65_536  # GitHub's comment limit


# --------------------------------------------------------------------- CLI
@pytest.fixture
def pair(tmp_path: Path) -> tuple[Path, Path]:
    old, new = build_report(), build_report()
    old.vulnerabilities = [v for v in old.vulnerabilities if v.id != "CVE-2024-3094"]
    old.threats = [t for t in old.threats if t.vulnerability != "CVE-2024-3094"]
    a, b = tmp_path / "old.json", tmp_path / "new.json"
    a.write_text(render(old, "json"))
    b.write_text(render(new, "json"))
    return a, b


def test_cli_markdown_to_stdout_by_default(pair: tuple[Path, Path]) -> None:
    result = runner.invoke(cli.app, ["diff", str(pair[0]), str(pair[1])])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith(COMMENT_MARKER)
    assert "### New vulnerabilities (1)" in result.stdout


def test_cli_json_to_stdout(pair: tuple[Path, Path]) -> None:
    result = runner.invoke(cli.app, ["diff", str(pair[0]), str(pair[1]), "-f", "json", "-o", "-"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["vulnerabilities"]["new"][0]["id"] == "CVE-2024-3094"


def test_cli_writes_both_files(pair: tuple[Path, Path], tmp_path: Path) -> None:
    out = tmp_path / "d"
    result = runner.invoke(
        cli.app,
        ["diff", str(pair[0]), str(pair[1]), "-f", "markdown", "-f", "json", "-o", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert (out / "diff.md").read_text().startswith(COMMENT_MARKER)
    assert json.loads((out / "diff.json").read_text())["format"] == "startup-sbom-diff"
    if os.name == "posix":
        assert (out / "diff.md").stat().st_mode & 0o777 == 0o600
    assert "wrote" in result.stderr
    quiet = runner.invoke(cli.app, ["diff", str(pair[0]), str(pair[1]), "-o", str(out), "-q"])
    assert quiet.stderr == ""


@pytest.mark.parametrize(
    ("level", "code"),
    [("none", 0), ("low", 1), ("critical", 1), ("attend", 1), ("act", 0)],
)
def test_cli_fail_on_new(pair: tuple[Path, Path], level: str, code: int) -> None:
    result = runner.invoke(cli.app, ["diff", str(pair[0]), str(pair[1]), "--fail-on-new", level])
    assert result.exit_code == code, result.output
    if code:
        assert f"--fail-on-new {level}" in result.stderr


def test_cli_reverse_diff_never_fails(pair: tuple[Path, Path]) -> None:
    result = runner.invoke(cli.app, ["diff", str(pair[1]), str(pair[0]), "--fail-on-new", "low"])
    assert result.exit_code == 0
    assert "### Fixed vulnerabilities (1)" in result.stdout


@pytest.mark.parametrize(
    ("args", "code", "message"),
    [
        (["-f", "markdown", "-f", "json"], 2, "exactly one --format"),
        (["-f", "html"], 2, "html"),
        (["--fail-on-new", "always"], 2, "always"),
    ],
)
def test_cli_usage_errors(
    pair: tuple[Path, Path], args: list[str], code: int, message: str
) -> None:
    result = runner.invoke(cli.app, ["diff", str(pair[0]), str(pair[1]), *args])
    assert result.exit_code == code
    assert message in result.output + result.stderr


def test_cli_bad_inputs(pair: tuple[Path, Path], tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"metadata": {"schema_version": "1.0"}}')
    for args, message in [
        ([str(tmp_path / "missing.json"), str(pair[1])], "cannot open"),
        ([str(pair[0]), str(bad)], "uses report schema 1.0"),
        ([str(tmp_path), str(pair[1])], "not a regular file"),
    ]:
        result = runner.invoke(cli.app, ["diff", *args])
        assert result.exit_code == 2
        assert message in result.stderr


def test_cli_old_schema_2_2_report_still_loads(pair: tuple[Path, Path], tmp_path: Path) -> None:
    doc = json.loads(pair[0].read_text())
    doc["metadata"]["schema_version"] = "2.2"
    del doc["policy"]
    old = tmp_path / "old22.json"
    old.write_text(json.dumps(doc))
    assert runner.invoke(cli.app, ["diff", str(old), str(pair[1])]).exit_code == 0
