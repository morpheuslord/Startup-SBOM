"""One shared view of the actionable vulnerability matches, for finding-oriented formats.

DefectDojo and OCSF both describe "a vulnerability in a package on this system" as one
finding.  :class:`VulnFinding` gathers what they need for that (the threat, the attack
chains it feeds, exploit availability, the in-image location) so both formats tell the
same story and use the same stable ids as SARIF and the native report.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from startup_sbom.models import (
    AttackChain,
    CVSSScore,
    Package,
    Reachability,
    Report,
    Severity,
    SSVCDecision,
    Threat,
    Vulnerability,
    VulnStatus,
)
from startup_sbom.report.native import (
    package_db_path,
    package_reachability,
    threats_by_vuln,
    vuln_reachability,
    vuln_score,
    vuln_severity,
)
from startup_sbom.threat.reverse import threat_id_for

#: Statuses that are not open findings (the distribution says fixed / not affected).
CLOSED = frozenset({VulnStatus.FIXED, VulnStatus.NOT_AFFECTED})


def finding_path(report: Report, pkg: Package | None, threat: Threat | None) -> str:
    """Best in-image location of a finding: the executable that runs it, else its package DB."""
    if threat is not None and threat.binaries:
        return threat.binaries[0]
    if threat is not None and threat.services:
        svc = report.service_by_id().get(threat.services[0])
        if svc is not None and svc.executables:
            return svc.executables[0]
    if pkg is not None:
        for svc in report.services:
            if pkg.id in svc.packages and svc.executables:
                return svc.executables[0]
        return package_db_path(pkg)
    return "/"


@dataclass(frozen=True, slots=True)
class VulnFinding:
    """An open vulnerability match plus the context every finding format shares."""

    vuln: Vulnerability
    package: Package | None
    threat: Threat | None
    reachability: Reachability
    chains: tuple[AttackChain, ...]
    path: str
    exploit_available: bool

    @property
    def uid(self) -> str:
        """The threat id: stable across scans of the same input, also without a threat."""
        return self.threat.id if self.threat else threat_id_for(self.vuln.id, self.vuln.package)

    @property
    def severity(self) -> Severity:
        return vuln_severity(self.vuln)

    @property
    def score(self) -> float | None:
        return vuln_score(self.vuln)

    @property
    def ssvc(self) -> SSVCDecision | None:
        return self.threat.ssvc.decision if self.threat and self.threat.ssvc else None

    @property
    def cve(self) -> str | None:
        """The CVE id of the match (its own id or a CVE alias), if it has one."""
        for ident in (self.vuln.id, *self.vuln.aliases):
            if ident.upper().startswith("CVE-"):
                return ident
        return None

    @property
    def package_name(self) -> str:
        return self.package.name if self.package else self.vuln.package_name

    @property
    def purl(self) -> str:
        return (self.package.purl if self.package else None) or self.vuln.package

    def best_cvss(self, version: str = "") -> CVSSScore | None:
        """The highest scored CVSS entry, optionally of one major ``version`` ("3").

        On equal scores v3/v4 win over v2.
        """
        scored = [
            c for c in self.vuln.cvss if c.base_score is not None and c.version.startswith(version)
        ]
        if not scored:
            return None
        return max(scored, key=lambda c: (c.base_score or 0.0, not c.version.startswith("2")))


def vulnerability_findings(report: Report) -> Iterator[VulnFinding]:
    """Open findings of a :func:`~startup_sbom.report.native.canonical` report, in id order.

    One per ``(vulnerability, package)``: the strongest threat stands for the match.
    """
    pkgs = report.package_by_id()
    by_vuln = threats_by_vuln(report)
    pkg_reach = package_reachability(report)
    chains_by_threat: dict[str, list[AttackChain]] = {}
    for chain in report.attack_chains:
        for tid in dict.fromkeys(s.threat for s in chain.steps if s.threat):
            chains_by_threat.setdefault(tid, []).append(chain)
    exploitable = {b.cve for b in report.intel if b.exploit_available}
    for v in report.vulnerabilities:
        if v.status in CLOSED:
            continue
        threats = by_vuln.get((v.id, v.package), [])
        threat = threats[0] if threats else None
        pkg = pkgs.get(v.package)
        yield VulnFinding(
            vuln=v,
            package=pkg,
            threat=threat,
            reachability=vuln_reachability(report, v, threats=by_vuln, pkg_reach=pkg_reach),
            chains=tuple(chains_by_threat.get(threat.id, ())) if threat else (),
            path=finding_path(report, pkg, threat),
            exploit_available=v.kev is not None
            or any(i in exploitable for i in (v.id, *v.aliases)),
        )
