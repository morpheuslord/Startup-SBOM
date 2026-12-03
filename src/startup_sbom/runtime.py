"""Runtime evidence from the live host (``host:`` mode only).

A :class:`~startup_sbom.sources.host.ProcSnapshot` says which code files each
running process has mapped.  :class:`RuntimeEvidence` turns that into two things:

* ``loaded_in_memory`` evidence on every package whose code is mapped right now
  (``Package.loaded_by`` / ``Package.evidence``).  It can only *raise* confidence
  in a finding: a library that is not loaded now may still be loaded later, so its
  absence is never used to call anything ``not_affected``.
* ``stale_library`` findings: a process maps a file that was deleted or replaced
  on disk (a package upgrade writes a new file), so the patched code is installed
  but the old code keeps running until the service named in the finding restarts.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from startup_sbom.explain.provenance import Provenance
from startup_sbom.models import (
    EvidenceKind,
    InitSystem,
    Report,
    Severity,
    SupplyChainFinding,
    SupplyChainInventory,
    VulnStatus,
)
from startup_sbom.pkgdb.ownership import FileOwnerIndex
from startup_sbom.rootfs import RootFS
from startup_sbom.sources.host import LiveProcess, MappedFile, ProcSnapshot
from startup_sbom.supplychain.provenance import MAX_EVIDENCE, finding_id

STALE = "stale_library"
SOURCE = "/proc/<pid>/maps"
_SHOWN = 5
_ACTIVE = (VulnStatus.AFFECTED, VulnStatus.NO_FIX_AVAILABLE, VulnStatus.UNDER_INVESTIGATION)


@dataclass(slots=True)
class _Stale:
    """Replaced code still running in one restart target (a unit or a lone process)."""

    who: str
    service: str | None
    packages: set[str] = field(default_factory=set)
    lines: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RuntimeSummary:
    """Key numbers of one runtime pass, for the stage digest."""

    processes: int
    loaded_packages: int
    stale: int


class RuntimeEvidence:
    """Attaches live-process facts to a report (packages, evidence, findings)."""

    def __init__(self, report: Report, fs: RootFS, owners: FileOwnerIndex) -> None:
        self.report = report
        self.fs = fs
        self.owners = owners
        self.packages = report.package_by_id()
        self.services = report.service_by_id()
        self.units = {
            s.name: s for s in report.services if s.init_system is InitSystem.SYSTEMD and s.name
        }
        # Report binaries and their libraries know their package even when no
        # package database lists the path (language runtimes, vendored code).
        self.known: dict[str, str] = {}
        for b in report.binaries:
            if b.package:
                self.known.setdefault(b.path, b.package)
            for lib in b.libraries:
                if lib.path and lib.package:
                    self.known.setdefault(lib.path, lib.package)

    def apply(
        self, snap: ProcSnapshot, *, inventory: SupplyChainInventory | None = None
    ) -> RuntimeSummary:
        """Record what ``snap`` shows on the report; returns the key numbers.

        With ``inventory`` (a scan) the stale-library findings go there, together with
        the packages each one names, so :meth:`rate` can weigh them against the
        vulnerabilities matched later, in a scan or a rematch alike.
        """
        loaded: dict[str, set[str]] = defaultdict(set)
        first_path: dict[str, str] = {}
        stale: dict[str, _Stale] = {}
        for proc in snap.processes:
            who, service = self._who(proc)
            for m in proc.mapped:
                pkgs = self._packages_of(m.path)
                if not pkgs:
                    continue  # memfd, JIT caches, files no package or binary claims
                for pid in pkgs:
                    loaded[pid].add(who)
                    first_path.setdefault(pid, m.path)
                reason = self._staleness(m)
                if reason is not None:
                    entry = stale.setdefault(who, _Stale(who, service))
                    entry.packages.update(pkgs)
                    entry.lines.append(f"pid {proc.pid} ({proc.name}) maps {m.path} ({reason})")
        prov = Provenance(self.report.evidence, self.report.derivations)
        for pid, whos in sorted(loaded.items()):
            pkg = self.packages[pid]
            pkg.loaded_by = sorted(whos)
            eid = prov.fact(
                EvidenceKind.LOADED_IN_MEMORY,
                f"{pkg.name} {pkg.version} is loaded in memory by {_listed(pkg.loaded_by)}",
                SOURCE,
                locator=first_path[pid],
            )
            if eid not in pkg.evidence:
                pkg.evidence.append(eid)
        self.report.evidence = prov.sorted_evidence()
        findings = [self._finding(s) for s in stale.values()]
        if inventory is None:
            self.report.supply_chain.findings = _merged(self.report.supply_chain.findings, findings)
        else:
            inventory.findings = _merged(inventory.findings, findings)
            for s in stale.values():
                inventory.stale_packages[finding_id(STALE, s.who)] = sorted(s.packages)
        return RuntimeSummary(len(snap.processes), len(loaded), len(findings))

    @staticmethod
    def rate(report: Report, inventory: SupplyChainInventory) -> None:
        """Raise stored stale-library findings to high when their code is vulnerable."""
        changed = False
        for f in report.supply_chain.findings:
            pkgs = inventory.stale_packages.get(f.id)
            if pkgs and f.severity is not Severity.HIGH and _vulnerable(report, set(pkgs)):
                f.severity = Severity.HIGH
                changed = True
        if changed:
            report.supply_chain.findings = _merged(report.supply_chain.findings, [])

    # ------------------------------------------------------------------ helpers
    def _who(self, proc: LiveProcess) -> tuple[str, str | None]:
        """How the report names a process: its Service id, its unit, or its name."""
        if proc.unit is None:
            return f"process:{proc.name}", None
        svc = self.units.get(proc.unit)
        return (svc.id, svc.id) if svc is not None else (proc.unit, None)

    def _packages_of(self, path: str) -> list[str]:
        owned = [p for p in self.owners.owners(path) if p in self.packages]
        if owned:
            return owned
        pkg = self.known.get(path)
        return [pkg] if pkg in self.packages else []

    def _staleness(self, m: MappedFile) -> str | None:
        """Why the mapped code differs from the file on disk, or ``None`` if it does not."""
        if m.deleted:
            return "deleted on disk"
        st = self.fs.try_stat(m.path)
        if st is None or st.inode is None or st.inode == m.inode:
            return None
        return f"replaced on disk: inode {m.inode} running, {st.inode} installed"

    def _finding(self, s: _Stale) -> SupplyChainFinding:
        pkgs = [self.packages[p] for p in sorted(s.packages)]
        names = ", ".join(f"{p.name} {p.version}" for p in pkgs[:_SHOWN])
        exposed = s.service is not None and self.services[s.service].network_exposed
        vulnerable = _vulnerable(self.report, s.packages)
        lines = sorted(set(s.lines))
        if len(lines) > MAX_EVIDENCE:
            lines = [*lines[:MAX_EVIDENCE], f"... and {len(lines) - MAX_EVIDENCE} more"]
        return SupplyChainFinding(
            id=finding_id(STALE, s.who),
            kind=STALE,
            severity=Severity.HIGH if exposed or vulnerable else Severity.MEDIUM,
            subject=s.who,
            title=f"{_unit_label(s.who)} still runs replaced code of {names}",
            detail=(
                "The package on disk was updated, but the running process keeps the old "
                f"code mapped until it restarts. {restart_hint(s.who)}."
            ),
            evidence=lines,
        )


def _merged(
    old: list[SupplyChainFinding], new: list[SupplyChainFinding]
) -> list[SupplyChainFinding]:
    """``old`` with ``new`` replacing findings of the same id, in report order."""
    ids = {f.id for f in new}
    out = [f for f in old if f.id not in ids] + new
    out.sort(key=lambda f: (-f.severity.rank, f.kind, f.subject, f.id))
    return out


def _vulnerable(report: Report, packages: set[str]) -> bool:
    return any(v.package in packages and v.status in _ACTIVE for v in report.vulnerabilities)


def restart_hint(who: str) -> str:
    """What to restart so the patched code is loaded."""
    unit = who.removeprefix("systemd:")
    if who.startswith("process:"):
        return f"Restart the process {who.removeprefix('process:')}"
    if unit == "init.scope":
        return "Re-execute PID 1 with systemctl daemon-reexec"
    if unit.endswith(".scope"):
        return f"Restart the processes in {unit} (for a login session, log out and back in)"
    return f"Restart {unit} (systemctl restart {unit})"


def _unit_label(who: str) -> str:
    return who.removeprefix("systemd:").removeprefix("process:")


def _listed(whos: list[str]) -> str:
    shown = ", ".join(_unit_label(w) for w in whos[:_SHOWN])
    more = f" and {len(whos) - _SHOWN} more" if len(whos) > _SHOWN else ""
    return shown + more
