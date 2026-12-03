"""The CI gate behind ``--fail-on``, ``--policy`` and ``diff --fail-on-new``.

Kept import-light: the CLI needs :class:`FailOn` before any analysis code loads.

There is exactly one gate.  It leaves out findings covered by a valid exception,
applies the ``--fail-on`` threshold to what is left, and fails when the policy
verdict is ``fail``.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum

from startup_sbom.models import Report, Severity, SSVCDecision, Threat, Vulnerability, VulnStatus
from startup_sbom.policy.view import PolicyView

#: Vulnerability statuses that still need action: the only ones the gate counts.
ACTIVE_STATUSES = frozenset(
    {VulnStatus.AFFECTED, VulnStatus.NO_FIX_AVAILABLE, VulnStatus.UNDER_INVESTIGATION}
)


class FailOn(StrEnum):
    none = "none"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"
    attend = "attend"
    act = "act"


class Gate:
    """Decides whether a report (or part of one) should fail the build."""

    def __init__(self, fail_on: FailOn | str) -> None:
        self.level = FailOn(fail_on)

    def reached(
        self,
        report: Report,
        *,
        vulnerabilities: Iterable[Vulnerability] | None = None,
        threats: Iterable[Threat] | None = None,
    ) -> bool:
        """Whether the ``--fail-on`` threshold is reached, ignoring accepted risk.

        ``vulnerabilities`` / ``threats`` narrow the check to part of ``report``
        (diff mode passes only what is new); by default the whole report counts.
        """
        if self.level is FailOn.none:
            return False
        view = PolicyView.of(report)
        if self.level in (FailOn.attend, FailOn.act):
            wanted = {SSVCDecision.ACT}
            if self.level is FailOn.attend:
                wanted.add(SSVCDecision.ATTEND)
            # A threat of a match that VEX (or the matcher) settled as not_affected/fixed
            # never gates, even if an older report still carries it.
            settled = {
                (v.id, v.package) for v in report.vulnerabilities if v.status not in ACTIVE_STATUSES
            }
            return any(
                t.ssvc is not None
                and t.ssvc.decision in wanted
                and (t.vulnerability, t.package) not in settled
                and view.accepted_pair(t.vulnerability, t.package) is None
                for t in (report.threats if threats is None else threats)
            )
        threshold = Severity(self.level.value).rank
        return any(
            v.severity.rank >= threshold
            and v.status in ACTIVE_STATUSES
            and view.accepted_pair(v.id, v.package) is None
            for v in (report.vulnerabilities if vulnerabilities is None else vulnerabilities)
        )

    def violated(self, report: Report) -> bool:
        """The full gate: threshold reached, or the policy verdict is ``fail``."""
        policy_failed = report.policy is not None and report.policy.verdict == "fail"
        return policy_failed or self.reached(report)
