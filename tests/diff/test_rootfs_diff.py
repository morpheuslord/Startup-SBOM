"""End to end: two real scans of fsbuilder images that differ by one setuid binary and one
enabled socket unit.  The diff must show the new attack chains and the new service."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

import startup_sbom.vulns as vulns_pkg
from fsbuilder import File, Spec, Symlink, build_tar
from startup_sbom import cli
from startup_sbom.context import ScanContext, ScanOptions
from startup_sbom.diff.engine import ReportDiffer
from startup_sbom.diff.render import render_markdown_diff
from startup_sbom.models import CVSSScore, Package, Report, Severity, Vulnerability
from startup_sbom.net import HttpClient
from startup_sbom.pipeline import scan
from startup_sbom.report import render

ELF = File(b"\x7fELF\x02\x01\x01" + b"\x00" * 9, mode=0o755)
DPKG_STATUS = """\
Package: policykit-1
Status: install ok installed
Architecture: amd64
Version: 0.105-33

Package: openssh-server
Status: install ok installed
Architecture: amd64
Version: 1:9.2p1-2
"""
BASE: Spec = {
    "/etc/os-release": 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n',
    "/var/lib/dpkg/status": DPKG_STATUS,
    "/var/lib/dpkg/info/policykit-1.list": "/usr/bin/pkexec\n",
    "/var/lib/dpkg/info/openssh-server.list": (
        "/usr/sbin/sshd\n/usr/lib/systemd/system/ssh.socket\n/usr/lib/systemd/system/ssh@.service\n"
    ),
    "/usr/sbin/sshd": ELF,
    "/usr/bin/pkexec": ELF,
    "/usr/lib/systemd/systemd": ELF,
    "/sbin/init": Symlink("/usr/lib/systemd/systemd"),
    "/usr/lib/systemd/system/ssh.socket": (
        "[Socket]\nListenStream=22\nAccept=yes\n[Install]\nWantedBy=sockets.target\n"
    ),
    "/usr/lib/systemd/system/ssh@.service": (
        "[Service]\nExecStart=-/usr/sbin/sshd -i\nStandardInput=socket\n"
    ),
}
# The changed image: pkexec becomes setuid root and the ssh socket unit is enabled.
CHANGED: Spec = {
    **BASE,
    "/usr/bin/pkexec": File(ELF.data, mode=0o4755),
    "/etc/systemd/system/sockets.target.wants/ssh.socket": Symlink(
        "/usr/lib/systemd/system/ssh.socket"
    ),
}
PWNKIT = "CVE-2021-4034"
REGRESSHION = "CVE-2024-6387"


def fake_matches(
    ctx: ScanContext, packages: list[Package], http: HttpClient
) -> list[Vulnerability]:
    """Offline stand-in for OSV: the same two vulnerabilities in both images."""
    known = {
        "policykit-1": (PWNKIT, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        "openssh-server": (REGRESSHION, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    }
    out = []
    for p in packages:
        if p.name in known:
            vid, vector, score = known[p.name]
            out.append(
                Vulnerability(
                    id=vid,
                    sources=["osv"],
                    package=p.id,
                    package_name=p.name,
                    installed_version=p.version,
                    severity=Severity.HIGH,
                    cvss=[CVSSScore(version="3.1", vector=vector, base_score=score)],
                    summary=f"{vid} test fixture",
                )
            )
    return out


@pytest.fixture
def scans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Report, Report, Report]:
    """(old, new, new scanned again) from tar images so setuid files stay owned by root."""
    monkeypatch.setattr(vulns_pkg, "match_vulnerabilities", fake_matches)
    opts = ScanOptions(
        offline=True,
        vuln_sources=("osv",),
        epss=False,
        kev=False,
        eol=False,
        language_packages=False,
    )
    old = build_tar(tmp_path / "old.tar", BASE)
    new = build_tar(tmp_path / "new.tar", CHANGED)
    return (
        scan(f"tar:{old}", opts),
        scan(f"tar:{new}", opts),
        scan(f"tar:{new}", opts),
    )


def test_new_chain_and_service_appear(scans: tuple[Report, Report, Report]) -> None:
    old, new, _ = scans
    assert old.attack_chains == []
    d = ReportDiffer(old, new).diff()

    # the enabled socket unit: a service that now starts automatically and listens on :22
    [svc] = d.services.newly_started
    assert svc.id == "systemd:ssh@.service"
    assert svc.activation == ["socket"]
    assert svc.listens == ["tcp *:22"]
    assert svc.packages == ["openssh-server"]
    assert [s.id for s in d.services.newly_exposed] == ["systemd:ssh@.service"]

    # the setuid binary: a hardening regression and a local privilege-escalation chain
    assert ("/usr/bin/pkexec", "setuid", "true") in {
        (r.subject, r.field, r.new) for r in d.hardening_regressions
    }
    new_ids = {c.id for c in d.attack_chains.new}
    assert new_ids == {c.id for c in new.attack_chains}
    assert all(cid.startswith("chain-") for cid in new_ids)
    local = [c for c in d.attack_chains.new if c.entry == "local:unprivileged"]
    assert local
    assert local[0].goal == "root"
    assert any(PWNKIT in step for step in local[0].steps)
    remote = [c for c in d.attack_chains.new if c.entry == "remote"]
    assert remote
    assert all(c.goal == "root" for c in remote)
    assert d.attack_chains.removed == []

    # same packages and the same vulnerability matches: nothing "new" there
    assert d.packages.added == d.packages.removed == d.packages.changed == []
    assert d.vulnerabilities.new == []
    assert d.vulnerabilities.fixed == []


def test_chain_ids_are_stable_across_rescans(scans: tuple[Report, Report, Report]) -> None:
    _, new, again = scans
    assert [c.id for c in new.attack_chains] == [c.id for c in again.attack_chains]
    assert ReportDiffer(new, again).diff().empty


def test_markdown_and_cli_on_the_real_pair(
    scans: tuple[Report, Report, Report], tmp_path: Path
) -> None:
    old, new, _ = scans
    text = render_markdown_diff(ReportDiffer(old, new).diff())
    assert "### New attack chains" in text
    assert "### Services newly started automatically (1)" in text
    assert "/usr/bin/pkexec | setuid | false | true" in text
    a, b = tmp_path / "old.json", tmp_path / "new.json"
    a.write_text(render(old, "json"))
    b.write_text(render(new, "json"))
    out = tmp_path / "out"
    result = CliRunner().invoke(
        cli.app, ["diff", str(a), str(b), "-f", "json", "-o", str(out), "--fail-on-new", "high"]
    )
    assert result.exit_code == 0, result.output  # nothing *new* is a high vulnerability
    doc = json.loads((out / "diff.json").read_text())
    assert {c["id"] for c in doc["attack_chains"]["new"]} == {c.id for c in new.attack_chains}
    assert doc["services"]["newly_started"][0]["id"] == "systemd:ssh@.service"
