"""Compare two native reports: what a change to an image added, removed or weakened.

Items are matched by stable keys so the diff survives re-scans:

* packages by purl identity (type, namespace, name, ``arch``), so a version bump
  is a *change*;
* vulnerabilities and SSVC decisions by vulnerability id plus package identity;
* attack chains by their stable chain id;
* supply-chain findings by kind plus subject identity;
* services by service id, binaries by path.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from startup_sbom.models import (
    AttackChain,
    ContainerInfo,
    Hardening,
    Package,
    Report,
    Service,
    SSVCDecision,
    SupplyChainFinding,
    Threat,
    Vulnerability,
)
from startup_sbom.policy.gate import ACTIVE_STATUSES
from startup_sbom.policy.view import PolicyView
from startup_sbom.purls import PurlKey
from startup_sbom.report.native import listen_text, service_reachability, vuln_severity
from startup_sbom.threat.ssvc import RANK as SSVC_RANK

#: Hardening switches whose loss (true -> false) is a regression.
PROTECTIONS = (
    "no_new_privileges",
    "dynamic_user",
    "private_network",
    "private_tmp",
    "private_devices",
    "private_users",
    "restrict_suid_sgid",
    "system_call_filter",
)
#: Exposure-score increase (systemd-analyze scale 0-10) worth reporting.
EXPOSURE_STEP = 0.05


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReportSide(_Model):
    scan_id: str
    target: str
    tool_version: str
    started: datetime
    os: str


class PackageRef(_Model):
    id: str
    name: str
    version: str

    @classmethod
    def of(cls, p: Package) -> PackageRef:
        return cls(id=p.id, name=p.name, version=p.version)


class VersionChange(_Model):
    identity: str
    name: str
    old_version: str
    new_version: str


class ServiceRef(_Model):
    id: str
    name: str
    activation: list[str] = Field(default_factory=list)
    listens: list[str] = Field(default_factory=list)
    user: str
    packages: list[str] = Field(default_factory=list)


class VulnRef(_Model):
    id: str
    finding: str  # threat id scheme
    package: str  # Package.id
    package_name: str
    version: str
    severity: str
    status: str
    kev: bool = False
    epss: float | None = None
    ssvc: str | None = None
    accepted: bool = False  # covered by a risk exception in the new report


class SSVCChange(_Model):
    vulnerability: str
    package_name: str
    old: str | None
    new: str | None
    escalated: bool


class ChainRef(_Model):
    id: str
    entry: str
    goal: str
    score: float
    ssvc: str
    mitigated: bool
    steps: list[str] = Field(default_factory=list)

    @classmethod
    def of(cls, c: AttackChain) -> ChainRef:
        return cls(
            id=c.id,
            entry=c.entry,
            goal=c.goal,
            score=c.score,
            ssvc=c.ssvc_decision.value,
            mitigated=c.mitigated,
            steps=[f"{s.from_state} -> {s.to_state}: {s.title}" for s in c.steps],
        )


class Regression(_Model):
    subject: str  # service id, binary path or "container"
    field: str
    old: str
    new: str


class SupplyChainRef(_Model):
    id: str
    kind: str
    severity: str
    subject: str
    title: str

    @classmethod
    def of(cls, f: SupplyChainFinding) -> SupplyChainRef:
        return cls(
            id=f.id, kind=f.kind, severity=f.severity.value, subject=f.subject, title=f.title
        )


class PackageChanges(_Model):
    added: list[PackageRef] = Field(default_factory=list)
    removed: list[PackageRef] = Field(default_factory=list)
    changed: list[VersionChange] = Field(default_factory=list)


class ServiceChanges(_Model):
    newly_started: list[ServiceRef] = Field(default_factory=list)
    no_longer_started: list[ServiceRef] = Field(default_factory=list)
    newly_exposed: list[ServiceRef] = Field(default_factory=list)
    no_longer_exposed: list[ServiceRef] = Field(default_factory=list)


class VulnChanges(_Model):
    new: list[VulnRef] = Field(default_factory=list)
    fixed: list[VulnRef] = Field(default_factory=list)
    kev_new: list[VulnRef] = Field(default_factory=list)
    ssvc_changes: list[SSVCChange] = Field(default_factory=list)


class ChainChanges(_Model):
    new: list[ChainRef] = Field(default_factory=list)
    removed: list[ChainRef] = Field(default_factory=list)


class ProvenanceChanges(_Model):
    new_findings: list[SupplyChainRef] = Field(default_factory=list)
    resolved_findings: list[SupplyChainRef] = Field(default_factory=list)
    packages: list[Regression] = Field(default_factory=list)  # repository / signature changes


class ReportDiff(_Model):
    """Everything that changed between two scans (``startup-sbom diff -f json``)."""

    format: Literal["startup-sbom-diff"] = "startup-sbom-diff"
    version: Literal[1] = 1
    old: ReportSide
    new: ReportSide
    packages: PackageChanges = Field(default_factory=PackageChanges)
    services: ServiceChanges = Field(default_factory=ServiceChanges)
    vulnerabilities: VulnChanges = Field(default_factory=VulnChanges)
    attack_chains: ChainChanges = Field(default_factory=ChainChanges)
    hardening_regressions: list[Regression] = Field(default_factory=list)
    provenance: ProvenanceChanges = Field(default_factory=ProvenanceChanges)

    def counts(self) -> dict[str, int]:
        """Size of every section, in display order."""
        p, s, v, c = self.packages, self.services, self.vulnerabilities, self.attack_chains
        return {
            "new attack chains": len(c.new),
            "removed attack chains": len(c.removed),
            "services newly started": len(s.newly_started),
            "services newly network-exposed": len(s.newly_exposed),
            "new vulnerabilities": len(v.new),
            "fixed vulnerabilities": len(v.fixed),
            "newly KEV-listed": len(v.kev_new),
            "SSVC changes": len(v.ssvc_changes),
            "hardening regressions": len(self.hardening_regressions),
            "new supply-chain findings": len(self.provenance.new_findings),
            "packages added": len(p.added),
            "packages removed": len(p.removed),
            "packages changed": len(p.changed),
        }

    @property
    def empty(self) -> bool:
        return not any(self.counts().values()) and not self.provenance.packages


class ReportDiffer:
    """Computes a :class:`ReportDiff` and the items ``--fail-on-new`` should gate on."""

    def __init__(self, old: Report, new: Report) -> None:
        self.old = old
        self.new = new
        self._old_pkgs = old.package_by_id()
        self._new_pkgs = new.package_by_id()
        self._view = PolicyView.of(new)

    # ------------------------------------------------------------------ keys
    @staticmethod
    def identity(package_id: str, packages: dict[str, Package]) -> str:
        """Version-free identity of a package id (purl identity, else the id itself)."""
        pkg = packages.get(package_id)
        key = PurlKey.parse((pkg.purl if pkg else None) or package_id)
        return key.identity if key is not None else package_id

    def _vuln_key(self, v: Vulnerability, packages: dict[str, Package]) -> tuple[str, str]:
        return (v.id, self.identity(v.package, packages))

    @staticmethod
    def _active(report: Report) -> list[Vulnerability]:
        return [v for v in report.vulnerabilities if v.status in ACTIVE_STATUSES]

    def _best_ssvc(
        self, report: Report, packages: dict[str, Package]
    ) -> dict[tuple[str, str], tuple[SSVCDecision, Threat]]:
        """Highest SSVC decision per (vulnerability, package identity), with its threat."""
        best: dict[tuple[str, str], tuple[SSVCDecision, Threat]] = {}
        for t in report.threats:
            if t.ssvc is None:
                continue
            key = (t.vulnerability, self.identity(t.package, packages))
            cur = best.get(key)
            if cur is None or SSVC_RANK[t.ssvc.decision] > SSVC_RANK[cur[0]]:
                best[key] = (t.ssvc.decision, t)
        return best

    # ------------------------------------------------------------------ public
    def diff(self) -> ReportDiff:
        return ReportDiff(
            old=self._side(self.old),
            new=self._side(self.new),
            packages=self._packages(),
            services=self._services(),
            vulnerabilities=self._vulnerabilities(),
            attack_chains=self._chains(),
            hardening_regressions=self._hardening(),
            provenance=self._provenance(),
        )

    def new_vulnerabilities(self) -> list[Vulnerability]:
        """Active vulnerabilities of the new report that the old one did not have."""
        before = {self._vuln_key(v, self._old_pkgs) for v in self._active(self.old)}
        return [
            v for v in self._active(self.new) if self._vuln_key(v, self._new_pkgs) not in before
        ]

    def new_or_escalated_threats(self) -> list[Threat]:
        """Threats whose SSVC decision is new or higher than before."""
        before = self._best_ssvc(self.old, self._old_pkgs)
        out = []
        for key, (decision, t) in self._best_ssvc(self.new, self._new_pkgs).items():
            prev = before.get(key)
            if prev is None or SSVC_RANK[decision] > SSVC_RANK[prev[0]]:
                out.append(t)
        return out

    # ------------------------------------------------------------------ sections
    @staticmethod
    def _side(r: Report) -> ReportSide:
        m = r.metadata
        return ReportSide(
            scan_id=m.scan_id,
            target=m.target.reference,
            tool_version=m.tool_version,
            started=m.started,
            os=r.os.pretty_name or r.os.id,
        )

    def _packages(self) -> PackageChanges:
        old = {self.identity(p.id, self._old_pkgs): p for p in self.old.packages}
        new = {self.identity(p.id, self._new_pkgs): p for p in self.new.packages}
        return PackageChanges(
            added=[PackageRef.of(new[k]) for k in sorted(new.keys() - old.keys())],
            removed=[PackageRef.of(old[k]) for k in sorted(old.keys() - new.keys())],
            changed=[
                VersionChange(
                    identity=k,
                    name=new[k].name,
                    old_version=old[k].version,
                    new_version=new[k].version,
                )
                for k in sorted(new.keys() & old.keys())
                if old[k].version != new[k].version
            ],
        )

    @staticmethod
    def _service_ref(s: Service, packages: dict[str, Package]) -> ServiceRef:
        return ServiceRef(
            id=s.id,
            name=s.name,
            activation=sorted(a.value for a in s.activation),
            listens=sorted(
                listen_text(x.protocol, x.address, x.port, x.path)
                for x in s.listens
                if x.scope == "network"
            ),
            user=s.hardening.user,
            packages=[packages[p].name if p in packages else p for p in s.packages],
        )

    @staticmethod
    def _state(s: Service | None) -> tuple[bool, bool]:
        """(started automatically, network-exposed while started) of a service."""
        started = s is not None and service_reachability(s) is not None
        return started, started and s is not None and s.network_exposed

    def _services(self) -> ServiceChanges:
        old = self.old.service_by_id()
        new = self.new.service_by_id()
        out = ServiceChanges()
        for sid in sorted(old.keys() | new.keys()):
            o, n = old.get(sid), new.get(sid)
            (o_started, o_exposed), (n_started, n_exposed) = self._state(o), self._state(n)
            if n is not None:
                if n_started and not o_started:
                    out.newly_started.append(self._service_ref(n, self._new_pkgs))
                if n_exposed and not o_exposed:
                    out.newly_exposed.append(self._service_ref(n, self._new_pkgs))
            if o is not None:
                if o_started and not n_started:
                    out.no_longer_started.append(self._service_ref(o, self._old_pkgs))
                if o_exposed and not n_exposed:
                    out.no_longer_exposed.append(self._service_ref(o, self._old_pkgs))
        return out

    def _vuln_ref(self, v: Vulnerability, report: Report) -> VulnRef:
        threats = [t for t in report.threats if (t.vulnerability, t.package) == (v.id, v.package)]
        decisions = [t.ssvc.decision for t in threats if t.ssvc is not None]
        return VulnRef(
            id=v.id,
            finding=PolicyView.vuln_finding_id(v),
            package=v.package,
            package_name=v.package_name,
            version=v.installed_version,
            severity=vuln_severity(v).value,
            status=v.status.value,
            kev=v.kev is not None,
            epss=v.epss,
            ssvc=max(decisions, key=lambda d: SSVC_RANK[d]).value if decisions else None,
            accepted=report is self.new and self._view.accepted_pair(v.id, v.package) is not None,
        )

    def _vulnerabilities(self) -> VulnChanges:
        old = {self._vuln_key(v, self._old_pkgs): v for v in self._active(self.old)}
        new = {self._vuln_key(v, self._new_pkgs): v for v in self._active(self.new)}
        out = VulnChanges(
            new=[self._vuln_ref(new[k], self.new) for k in sorted(new.keys() - old.keys())],
            fixed=[self._vuln_ref(old[k], self.old) for k in sorted(old.keys() - new.keys())],
            kev_new=[
                self._vuln_ref(v, self.new)
                for k, v in sorted(new.items())
                if v.kev is not None and (k not in old or old[k].kev is None)
            ],
        )
        before = self._best_ssvc(self.old, self._old_pkgs)
        after = self._best_ssvc(self.new, self._new_pkgs)
        for key in sorted(before.keys() & after.keys()):
            (o, _), (n, threat) = before[key], after[key]
            if o == n:
                continue
            pkg = self._new_pkgs.get(threat.package)
            out.ssvc_changes.append(
                SSVCChange(
                    vulnerability=key[0],
                    package_name=pkg.name if pkg else key[1],
                    old=o.value,
                    new=n.value,
                    escalated=SSVC_RANK[n] > SSVC_RANK[o],
                )
            )
        return out

    def _chains(self) -> ChainChanges:
        old = {c.id: c for c in self.old.attack_chains}
        new = {c.id: c for c in self.new.attack_chains}
        return ChainChanges(
            new=[
                ChainRef.of(new[k])
                for k in sorted(new.keys() - old.keys(), key=lambda k: (-new[k].score, k))
            ],
            removed=[
                ChainRef.of(old[k])
                for k in sorted(old.keys() - new.keys(), key=lambda k: (-old[k].score, k))
            ],
        )

    @staticmethod
    def _hardening_of(sid: str, o: Hardening, n: Hardening) -> Iterable[Regression]:
        if n.runs_as_root and not o.runs_as_root:
            yield Regression(subject=sid, field="user", old=o.user, new=n.user)
        for name in PROTECTIONS:
            if getattr(o, name) and not getattr(n, name):
                yield Regression(subject=sid, field=name, old="true", new="false")
        for name in ("protect_system", "protect_home"):
            before, after = getattr(o, name), getattr(n, name)
            if before and before != after:
                yield Regression(subject=sid, field=name, old=before, new=after or "unset")
        if o.capability_bounding_set is not None:
            if n.capability_bounding_set is None:
                yield Regression(
                    subject=sid, field="capability_bounding_set", old="limited", new="all"
                )
            elif added := sorted(set(n.capability_bounding_set) - set(o.capability_bounding_set)):
                yield Regression(
                    subject=sid, field="capability_bounding_set", old="", new="+" + ",".join(added)
                )
        if added := sorted(set(n.ambient_capabilities) - set(o.ambient_capabilities)):
            yield Regression(
                subject=sid, field="ambient_capabilities", old="", new="+" + ",".join(added)
            )
        if (
            o.exposure is not None
            and n.exposure is not None
            and n.exposure > o.exposure + EXPOSURE_STEP
        ):
            yield Regression(
                subject=sid, field="exposure", old=f"{o.exposure:.1f}", new=f"{n.exposure:.1f}"
            )

    @staticmethod
    def _container_regressions(
        o: ContainerInfo | None, n: ContainerInfo | None
    ) -> Iterable[Regression]:
        if n is None:
            return
        o = o or ContainerInfo()
        if n.privileged and not o.privileged:
            yield Regression(subject="container", field="privileged", old="false", new="true")
        if o.readonly_rootfs and not n.readonly_rootfs:
            yield Regression(subject="container", field="readonly_rootfs", old="true", new="false")
        if added := sorted(set(n.cap_add) - set(o.cap_add)):
            yield Regression(
                subject="container", field="cap_add", old="", new="+" + ",".join(added)
            )
        for name in ("network_mode", "pid_mode", "ipc_mode"):
            if getattr(n, name) == "host" and getattr(o, name) != "host":
                yield Regression(
                    subject="container", field=name, old=getattr(o, name) or "default", new="host"
                )
        old_socks = {m.destination for m in o.mounts if m.engine_socket}
        for m in n.mounts:
            if m.engine_socket and m.destination not in old_socks:
                yield Regression(
                    subject="container", field="engine_socket_mount", old="", new=m.destination
                )

    def _hardening(self) -> list[Regression]:
        out: list[Regression] = []
        old = self.old.service_by_id()
        for s in self.new.services:
            before = old.get(s.id)
            if before is not None and service_reachability(s) is not None:
                out += self._hardening_of(s.id, before.hardening, s.hardening)
        out += self._container_regressions(self.old.container, self.new.container)
        old_bins = {b.path: b for b in self.old.binaries}
        for b in self.new.binaries:
            prev = old_bins.get(b.path)
            for name in ("setuid", "setgid"):
                if getattr(b, name) and not (prev is not None and getattr(prev, name)):
                    out.append(Regression(subject=b.path, field=name, old="false", new="true"))
            caps = sorted(set(b.capabilities) - set(prev.capabilities if prev else []))
            if caps:
                out.append(
                    Regression(
                        subject=b.path, field="capabilities", old="", new="+" + ",".join(caps)
                    )
                )
        return out

    def _sc_key(self, f: SupplyChainFinding, packages: dict[str, Package]) -> tuple[str, str]:
        subject = self.identity(f.subject, packages) if f.subject in packages else f.subject
        return (f.kind, subject)

    def _provenance(self) -> ProvenanceChanges:
        old = {self._sc_key(f, self._old_pkgs): f for f in self.old.supply_chain.findings}
        new = {self._sc_key(f, self._new_pkgs): f for f in self.new.supply_chain.findings}
        out = ProvenanceChanges(
            new_findings=[SupplyChainRef.of(new[k]) for k in sorted(new.keys() - old.keys())],
            resolved_findings=[SupplyChainRef.of(old[k]) for k in sorted(old.keys() - new.keys())],
        )
        before = {self.identity(p.id, self._old_pkgs): p for p in self.old.packages}
        for p in self.new.packages:
            prev = before.get(self.identity(p.id, self._new_pkgs))
            if prev is None:
                continue
            if prev.repository and p.repository and prev.repository != p.repository:
                out.packages.append(
                    Regression(
                        subject=p.name, field="repository", old=prev.repository, new=p.repository
                    )
                )
            if prev.signed and p.signed is False:
                out.packages.append(
                    Regression(subject=p.name, field="signed", old="true", new="false")
                )
        return out
