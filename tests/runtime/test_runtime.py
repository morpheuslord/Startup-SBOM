"""RuntimeEvidence: loaded_in_memory evidence, stale-library findings and the host: stage."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import factory as F  # noqa: N812 - the shared threat-test factory
import pytest
from explaindata import regresshion_pkexec
from procfake import Proc, build_proc, line

from fsbuilder import File, Symlink, build_dir
from startup_sbom.context import ScanContext, ScanOptions
from startup_sbom.explain import LIVE_PREFIX, explain_report
from startup_sbom.models import (
    Confidence,
    EvidenceKind,
    Hardening,
    LibraryLink,
    Report,
    Severity,
    SupplyChainFinding,
    VulnStatus,
)
from startup_sbom.pkgdb.ownership import FileOwnerIndex
from startup_sbom.rootfs import DirectoryRootFS
from startup_sbom.runtime import STALE, RuntimeEvidence, restart_hint
from startup_sbom.sources import host
from startup_sbom.sources.host import LiveProcess, MappedFile, ProcReader, ProcSnapshot
from startup_sbom.threat import build_attack_chains, reverse_vulnerabilities

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX inodes and symlinks")

ELF = File(b"\x7fELF\x02\x01\x01" + b"\x00" * 9, mode=0o755)
SSL = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
SSHD = "/usr/sbin/sshd"


class World:
    """A tiny host: sshd + libssl on disk, a report that knows them, an owner index."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = build_dir(
            tmp_path / "root",
            {
                SSHD: ELF,
                SSL: ELF,
                "/lib": Symlink("usr/lib"),
                "/usr/lib/x86_64-linux-gnu/libvendored.so": ELF,
            },
        )
        self.fs = DirectoryRootFS(self.root)
        self.openssl = F.pkg("libssl3", "3.0.15-1")
        self.openssh = F.pkg("openssh-server", "1:9.2p1-2")
        self.vendored = F.pkg("vendored", "1.0")
        self.unrelated = F.pkg("bash", "5.2")
        self.ssh = F.service(
            "ssh.service",
            executables=[SSHD],
            packages=[self.openssh.id],
            listens=[F.tcp(22)],
        )
        self.cron = F.service("cron.service", executables=["/usr/sbin/cron"])
        sshd = F.binary(
            SSHD,
            package=self.openssh.id,
            used_by=[self.ssh.id],
            libraries=[
                LibraryLink(
                    soname="libvendored.so",
                    path="/usr/lib/x86_64-linux-gnu/libvendored.so",
                    package=self.vendored.id,
                )
            ],
        )
        self.report = F.make_report(
            packages=[self.openssl, self.openssh, self.vendored, self.unrelated],
            services=[self.ssh, self.cron],
            binaries=[sshd],
        )
        self.owners = FileOwnerIndex(self.fs)
        self.owners.add(self.openssl.id, ["/lib/x86_64-linux-gnu/libssl.so.3"])  # usr-merge
        self.owners.add(self.openssh.id, [SSHD])

    def inode(self, path: str) -> int:
        return os.stat(self.root / path.lstrip("/")).st_ino

    def proc(
        self, pid: int, unit: str | None, *mapped: MappedFile, name: str = "sshd"
    ) -> LiveProcess:
        return LiveProcess(pid, name, unit, list(mapped))

    def apply(self, *procs: LiveProcess, **snap: int) -> Report:
        RuntimeEvidence(self.report, self.fs, self.owners).apply(
            ProcSnapshot(list(procs), **snap)  # type: ignore[arg-type]
        )
        return self.report


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def _stale(report: Report) -> list[SupplyChainFinding]:
    return [f for f in report.supply_chain.findings if f.kind == STALE]


# --------------------------------------------------------------------------- loaded_in_memory
def test_loaded_in_memory_evidence_on_packages(world: World) -> None:
    r = world.apply(
        world.proc(
            812,
            "ssh.service",
            MappedFile(SSHD, world.inode(SSHD)),
            MappedFile(SSL, world.inode(SSL)),
        )
    )
    pkgs = r.package_by_id()
    assert pkgs[world.openssl.id].loaded_by == ["systemd:ssh.service"]
    assert pkgs[world.openssh.id].loaded_by == ["systemd:ssh.service"]
    assert pkgs[world.unrelated.id].loaded_by == []
    assert pkgs[world.unrelated.id].evidence == []
    ev = {e.id: e for e in r.evidence}
    (eid,) = pkgs[world.openssl.id].evidence
    assert ev[eid].kind is EvidenceKind.LOADED_IN_MEMORY
    assert ev[eid].source == "/proc/<pid>/maps"
    assert ev[eid].locator == SSL
    assert "libssl3 3.0.15-1 is loaded in memory by ssh.service" in ev[eid].statement
    assert _stale(r) == []  # same inode on disk: nothing stale


def test_report_binaries_claim_unowned_libraries(world: World) -> None:
    lib = "/usr/lib/x86_64-linux-gnu/libvendored.so"
    r = world.apply(world.proc(1, "ssh.service", MappedFile(lib, world.inode(lib))))
    assert r.package_by_id()[world.vendored.id].loaded_by == ["systemd:ssh.service"]


def test_unclaimed_mappings_are_ignored(world: World) -> None:
    r = world.apply(
        world.proc(
            1,
            "ssh.service",
            MappedFile("/memfd:jit", 9, deleted=True),
            MappedFile("/opt/random.so", 9, deleted=True),
            MappedFile("/does/not/exist", 4),
        )
    )
    assert all(not p.loaded_by for p in r.packages)
    assert _stale(r) == []
    assert r.evidence == []


def test_who_names_unknown_units_and_bare_processes(world: World) -> None:
    r = world.apply(
        world.proc(1, "user@1000.service", MappedFile(SSL, world.inode(SSL)), name="x"),
        world.proc(2, None, MappedFile(SSL, world.inode(SSL)), name="evil name"),
        world.proc(3, "cron.service", MappedFile(SSL, world.inode(SSL)), name="cron"),
    )
    assert r.package_by_id()[world.openssl.id].loaded_by == [
        "process:evil name",
        "systemd:cron.service",
        "user@1000.service",
    ]


def test_never_changes_vulnerability_status(world: World) -> None:
    v = F.vuln("CVE-2099-0001", world.unrelated, fixed=["5.3"])
    world.report.vulnerabilities = [v]
    world.apply(world.proc(1, "ssh.service", MappedFile(SSL, world.inode(SSL))))
    # bash is not loaded anywhere: that proves nothing, the vulnerability stays affected
    assert world.report.vulnerabilities[0].status is VulnStatus.AFFECTED


def test_apply_twice_is_idempotent(world: World) -> None:
    proc = world.proc(1, "ssh.service", MappedFile(SSL, 1, deleted=True))
    world.apply(proc)
    first = world.report.model_dump(mode="json")
    world.apply(proc)
    assert world.report.model_dump(mode="json") == first


# --------------------------------------------------------------------------- stale libraries
def test_deleted_mapping_is_stale_and_names_the_service(world: World) -> None:
    r = world.apply(world.proc(812, "ssh.service", MappedFile(SSL, 1234, deleted=True)))
    (f,) = _stale(r)
    assert f.subject == "systemd:ssh.service"
    assert f.severity is Severity.HIGH  # sshd listens on the network
    assert "ssh.service still runs replaced code of libssl3 3.0.15-1" in f.title
    assert "systemctl restart ssh.service" in (f.detail or "")
    assert f.evidence == [f"pid 812 (sshd) maps {SSL} (deleted on disk)"]
    assert f.id.startswith("SC-")


def test_replaced_inode_is_stale(world: World) -> None:
    old = world.inode(SSL) + 1
    r = world.apply(world.proc(5, "cron.service", MappedFile(SSL, old), name="cron"))
    (f,) = _stale(r)
    assert f.severity is Severity.MEDIUM  # cron is not network exposed
    assert f"inode {old} running, {world.inode(SSL)} installed" in f.evidence[0]


def test_vulnerable_package_raises_severity(world: World) -> None:
    world.report.vulnerabilities = [F.vuln("CVE-2099-0002", world.openssl, fixed=["3.0.16"])]
    r = world.apply(world.proc(5, "cron.service", MappedFile(SSL, 1, deleted=True)))
    assert _stale(r)[0].severity is Severity.HIGH


def test_missing_file_without_deleted_marker_is_not_stale(world: World) -> None:
    # Path no longer resolves but the kernel did not say "(deleted)": unknown, not stale.
    (world.root / SSL.lstrip("/")).unlink()
    r = world.apply(world.proc(5, "cron.service", MappedFile(SSL, 99)))
    assert _stale(r) == []


def test_stale_without_unit_names_the_process(world: World) -> None:
    r = world.apply(world.proc(9, None, MappedFile(SSL, 1, deleted=True), name="worker"))
    (f,) = _stale(r)
    assert f.subject == "process:worker"
    assert "Restart the process worker" in (f.detail or "")


def test_stale_evidence_is_bounded(world: World) -> None:
    procs = [world.proc(i, "cron.service", MappedFile(SSL, 1, deleted=True)) for i in range(1, 60)]
    (f,) = _stale(world.apply(*procs))
    assert len(f.evidence) == 26
    assert f.evidence[-1] == "... and 34 more"


def test_stale_findings_merge_with_existing_supply_chain_findings(world: World) -> None:
    keep = SupplyChainFinding(
        id="SC-KEEP", kind="unsigned_package", severity=Severity.LOW, subject="x", title="t"
    )
    world.report.supply_chain.findings = [keep]
    r = world.apply(world.proc(1, "ssh.service", MappedFile(SSL, 1, deleted=True)))
    assert [f.kind for f in r.supply_chain.findings] == [STALE, "unsigned_package"]


@pytest.mark.parametrize(
    ("who", "hint"),
    [
        ("systemd:ssh.service", "Restart ssh.service (systemctl restart ssh.service)"),
        ("init.scope", "Re-execute PID 1 with systemctl daemon-reexec"),
        ("session-3.scope", "Restart the processes in session-3.scope"),
        ("process:x", "Restart the process x"),
        ("user@1000.service", "Restart user@1000.service"),
    ],
)
def test_restart_hint(who: str, hint: str) -> None:
    assert restart_hint(who).startswith(hint)


# --------------------------------------------------------------------------- explain
def test_loaded_evidence_raises_link_confidence(world: World, ctx: ScanContext) -> None:
    # sshd reaches libssl only through a low-confidence dlopen edge ...
    r = world.report
    r.binaries[0].libraries.append(
        LibraryLink(
            soname="libssl.so.3",
            path=SSL,
            package=world.openssl.id,
            via="dlopen",
            confidence=Confidence.LOW,
        )
    )
    r.vulnerabilities = [
        F.vuln(
            "CVE-2099-0003",
            world.openssl,
            fixed=["3.0.16"],
            cvss_scores=[F.cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)],
        )
    ]
    r.threats = reverse_vulnerabilities(r, ctx)
    explain_report(r)
    (t,) = [t for t in r.threats if t.package == world.openssl.id]
    assert t.confidence is Confidence.LOW
    # ... until a running cron (not sshd) maps it: still not proof for the sshd path.
    world.apply(world.proc(1, "cron.service", MappedFile(SSL, world.inode(SSL))))
    explain_report(r)
    assert t.confidence is Confidence.LOW
    # sshd itself maps it: the edge is real.
    world.apply(world.proc(2, "ssh.service", MappedFile(SSL, world.inode(SSL))))
    explain_report(r)
    assert t.confidence is Confidence.HIGH
    loaded = r.package_by_id()[world.openssl.id].evidence
    assert set(loaded) <= set(t.evidence)


@pytest.fixture
def ctx(tmp_path: Path) -> ScanContext:
    root = tmp_path / "empty"
    root.mkdir()
    return ScanContext(fs=DirectoryRootFS(root), options=ScanOptions(offline=True))


def test_chain_steps_cite_loaded_evidence_idempotently(ctx: ScanContext, tmp_path: Path) -> None:
    r = regresshion_pkexec(ctx)
    explain_report(r)
    before = {s.id: s.derivation for c in r.attack_chains for s in c.steps}
    openssh = next(p for p in r.packages if p.name == "openssh-server")
    fs = DirectoryRootFS(build_dir(tmp_path / "host", {SSHD: ELF}))
    owners = FileOwnerIndex(fs)
    owners.add(openssh.id, [SSHD])
    snap = ProcSnapshot([LiveProcess(1, "sshd", "ssh", [MappedFile(SSHD, 1)])])
    RuntimeEvidence(r, fs, owners).apply(snap)
    explain_report(r)
    sshd_steps = [s for c in r.attack_chains for s in c.steps if s.rule in ("R1", "R2")]
    assert sshd_steps
    for s in sshd_steps:
        live = [e for e in s.evidence if e.startswith(LIVE_PREFIX)]
        statement = f"openssh-server {openssh.version} is loaded in memory by ssh"
        assert live == [LIVE_PREFIX + statement]
        assert s.derivation != before[s.id]  # the live fact joined the premises
    snapshot = r.model_dump(mode="json")
    explain_report(r)
    assert r.model_dump(mode="json") == snapshot  # no duplicated lines, same ids


def test_misconfiguration_steps_cite_their_running_service(ctx: ScanContext) -> None:
    caps = Hardening(user="app", ambient_capabilities=["CAP_SYS_ADMIN"])
    app = F.pkg("app", "1.0")
    svc = F.service("app.service", executables=["/usr/bin/app"], packages=[app.id], hardening=caps)
    r = F.make_report(packages=[app], services=[svc])
    r.attack_chains = build_attack_chains(r, [], ctx)
    app.loaded_by = [svc.id]
    from startup_sbom.explain.provenance import Provenance

    prov = Provenance()
    eid = prov.fact(EvidenceKind.LOADED_IN_MEMORY, "app 1.0 is loaded in memory by app", "x")
    app.evidence = [eid]
    r.evidence = prov.sorted_evidence()
    explain_report(r)
    r8 = [s for c in r.attack_chains for s in c.steps if s.rule == "R8"]
    assert r8
    assert any(e.startswith(LIVE_PREFIX) for e in r8[0].evidence)
    (dv,) = [d for d in r.derivations if d.id == r8[0].derivation]
    assert eid in dv.premises


# --------------------------------------------------------------------------- the host: stage
DPKG = """\
Package: openssh-server
Status: install ok installed
Architecture: amd64
Version: 1:9.2p1-2
"""
HOST_ROOT = {
    "/etc/os-release": 'ID=debian\nVERSION_ID="12"\n',
    "/var/lib/dpkg/status": DPKG,
    "/var/lib/dpkg/info/openssh-server.list": f"{SSHD}\n",
    SSHD: ELF,
    "/usr/lib/systemd/systemd": ELF,
    "/sbin/init": Symlink("/usr/lib/systemd/systemd"),
    "/usr/lib/systemd/system/ssh.service": (
        f"[Service]\nExecStart={SSHD} -D\n[Install]\nWantedBy=multi-user.target\n"
    ),
    "/etc/systemd/system/multi-user.target.wants/ssh.service": Symlink(
        "/usr/lib/systemd/system/ssh.service"
    ),
}


def _host_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    procs: dict[str, Proc],
    options: ScanOptions | None = None,
) -> tuple[Report, list[str], list[object]]:
    from startup_sbom.pipeline import scan
    from startup_sbom.sources import targets

    root = build_dir(tmp_path / "root", HOST_ROOT)
    proc_root = build_proc(tmp_path / "proc", procs)
    monkeypatch.setattr(host, "is_linux", lambda: True)
    monkeypatch.setattr(targets, "open_host", lambda root_="/": DirectoryRootFS(root))
    monkeypatch.setattr(host, "live_boot_timing", dict)
    monkeypatch.setattr(host, "ProcReader", lambda: ProcReader(str(proc_root)))
    stages: list[str] = []
    activity: list[object] = []
    report = scan(
        "host:",
        options or ScanOptions(offline=True, vuln_sources=(), eol=False, language_packages=False),
        progress=lambda e: stages.append(e.stage),
        activity=activity.append,
    )
    return report, stages, activity


def test_host_scan_reads_fake_proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    procs = {"812": Proc(line(SSHD, 1, deleted=True), "sshd", "0::/system.slice/ssh.service\n")}
    report, stages, activity = _host_scan(tmp_path, monkeypatch, procs)
    assert "Observing code loaded on the live host" in stages
    assert report.metadata.coverage.live_processes == 1
    (f,) = _stale(report)
    assert f.subject == "systemd:ssh.service"
    assert report.summary.supply_chain_findings >= 1
    pkg = next(p for p in report.packages if p.name == "openssh-server")
    assert pkg.loaded_by == ["systemd:ssh.service"]
    digests = [e for e in activity if getattr(e, "kind", "") == "digest"]
    assert any("1 service(s) still run replaced code" in getattr(e, "message", "") for e in digests)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads anything")
def test_host_scan_without_root_records_the_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    procs = {
        "1": Proc(line(SSHD, 1), maps_mode=0o000),
        "2": Proc(line(SSHD, 1), mnt_ns="mnt:[1]"),
    }
    report, _, _ = _host_scan(tmp_path, monkeypatch, procs)
    lim = " ".join(report.metadata.coverage.limitations)
    assert "memory maps of 1 process(es) could not be read (run as root" in lim
    assert "1 process(es) run in other mount namespaces" in lim
    assert _stale(report) == []


def test_dir_scan_never_reads_proc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from startup_sbom.pipeline import scan

    def explode() -> None:
        raise AssertionError("/proc must only be read in host: mode")

    monkeypatch.setattr(host, "ProcReader", explode)
    root = build_dir(tmp_path / "root", HOST_ROOT)
    report = scan(f"dir:{root}", ScanOptions(offline=True, vuln_sources=(), eol=False))
    assert report.metadata.coverage.live_processes is None
    assert all(not p.loaded_by for p in report.packages)


# --------------------------------------------------------------------------- rematch
#: A unit the report does not know: its stale code is medium until it turns vulnerable.
UNEXPOSED = "0::/system.slice/backup.service\n"


def _comparable(report: Report) -> dict[str, object]:
    from startup_sbom.report.native import canonical

    data = canonical(report).model_dump(mode="json")
    for key in ("scan_id", "started", "finished"):
        data["metadata"].pop(key)
    return data


def _no_proc(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode() -> None:
        raise AssertionError("a rematch must not read /proc")

    monkeypatch.setattr(host, "ProcReader", explode)


def _openssh_vuln(monkeypatch: pytest.MonkeyPatch) -> None:
    def match(ctx: object, packages: list[object], http: object) -> list[object]:
        ssh = next(p for p in packages if getattr(p, "name", "") == "openssh-server")
        return [F.vuln("CVE-2099-0004", ssh, fixed=["1:9.9p1-1"])]

    monkeypatch.setattr("startup_sbom.vulns.match_vulnerabilities", match)


def test_rematch_of_a_host_scan_keeps_runtime_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from startup_sbom.pipeline import rematch

    procs = {"812": Proc(line(SSHD, 1, deleted=True), "sshd", UNEXPOSED)}
    report, _, _ = _host_scan(tmp_path, monkeypatch, procs)
    assert report.inventory is not None
    assert [e.kind for e in report.inventory.evidence] == [EvidenceKind.LOADED_IN_MEMORY]
    (f,) = _stale(report)
    assert f.severity is Severity.MEDIUM  # not exposed, nothing vulnerable
    assert report.inventory.supply_chain.stale_packages[f.id]
    _no_proc(monkeypatch)
    options = ScanOptions(offline=True, vuln_sources=(), eol=False, language_packages=False)
    again = rematch(report, options, strict=True)
    assert _comparable(again) == _comparable(report)
    assert again.metadata.coverage.live_processes == 1


def test_stale_code_turns_high_once_it_is_vulnerable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from startup_sbom.pipeline import rematch

    procs = {"812": Proc(line(SSHD, 1, deleted=True), "sshd", UNEXPOSED)}
    quiet, _, _ = _host_scan(tmp_path, monkeypatch, procs)
    assert _stale(quiet)[0].severity is Severity.MEDIUM
    _openssh_vuln(monkeypatch)
    options = ScanOptions(offline=True, eol=False, language_packages=False)
    scanned, _, _ = _host_scan(tmp_path / "again", monkeypatch, procs, options)
    assert _stale(scanned)[0].severity is Severity.HIGH  # same as before the pipeline split
    _no_proc(monkeypatch)
    assert _comparable(rematch(scanned, options, strict=True)) == _comparable(scanned)
    # A rematch of the quiet inventory learns about the vulnerability and re-rates.
    assert _stale(rematch(quiet, options, strict=True))[0].severity is Severity.HIGH
