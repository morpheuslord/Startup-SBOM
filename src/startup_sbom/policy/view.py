"""Read-only lookups over ``Report.policy`` for renderers and the gate.

Renderers only need to know whether a finding is accepted and which rules
matched it.  This module depends on the report models alone, so the report
package and the CLI can use it without importing the policy engine.
"""

from __future__ import annotations

from startup_sbom.models import AcceptedRisk, PolicyResult, Report, Vulnerability


class PolicyView:
    """Accepted risk and rule matches of one report, indexed by finding id."""

    def __init__(self, result: PolicyResult | None) -> None:
        self.result = result
        self._accepted: dict[str, AcceptedRisk] = {}
        self._by_pair: dict[tuple[str, str], AcceptedRisk] = {}
        self._rules: dict[str, list[str]] = {}
        if result is None:
            return
        for acc in result.accepted:
            self._accepted.setdefault(acc.finding, acc)
            if acc.vulnerability and acc.package:
                self._by_pair.setdefault((acc.vulnerability, acc.package), acc)
        for rule in result.rules:
            for fid in rule.matched:
                self._rules.setdefault(fid, []).append(rule.id)

    @classmethod
    def of(cls, report: Report) -> PolicyView:
        return cls(report.policy)

    @staticmethod
    def vuln_finding_id(v: Vulnerability) -> str:
        """Finding id of a vulnerability match (the threat id scheme)."""
        from startup_sbom.threat.reverse import threat_id_for  # heavy; keep the gate light

        return threat_id_for(v.id, v.package)

    def accepted(self, finding_id: str) -> AcceptedRisk | None:
        return self._accepted.get(finding_id)

    def accepted_pair(self, vulnerability: str, package: str) -> AcceptedRisk | None:
        """Acceptance of a vulnerability in a package (covers every threat of the pair)."""
        return self._by_pair.get((vulnerability, package))

    def rules(self, finding_id: str) -> list[str]:
        return self._rules.get(finding_id, [])
