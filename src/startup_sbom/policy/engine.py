"""Evaluate a policy and risk exceptions against a report.

The result is stored in ``Report.policy`` so every output format can show it.
Accepted findings are never removed or changed: they are only listed as accepted
risk and left out of gating by :class:`~startup_sbom.policy.gate.Gate`.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path

from startup_sbom.models import (
    AcceptedRisk,
    ExceptionMatch,
    PolicyResult,
    PolicyRuleResult,
    Report,
)
from startup_sbom.policy.documents import ExceptionsDocument, PolicyDocument
from startup_sbom.policy.findings import Finding, FindingIndex, FindingKind, Vocabulary

#: Finding ids quoted in one verdict reason before "and N more".
MAX_IDS_IN_REASON = 5


class PolicyEngine:
    """A loaded policy and/or exceptions file, ready to evaluate reports."""

    def __init__(
        self,
        policy: PolicyDocument | None = None,
        exceptions: ExceptionsDocument | None = None,
        *,
        today: date | None = None,
    ) -> None:
        self.policy = policy
        self.exceptions = exceptions
        self.today = today or datetime.now(UTC).date()

    @classmethod
    def load(
        cls, policy: Path | None, exceptions: Path | None, *, today: date | None = None
    ) -> PolicyEngine | None:
        """Load the files given on the command line (``None`` when neither was given).

        Raises :class:`~startup_sbom.errors.PolicyError` or
        :class:`~startup_sbom.errors.ExceptionsError` for an unreadable or invalid file.
        """
        if policy is None and exceptions is None:
            return None
        return cls(
            PolicyDocument.from_file(policy) if policy is not None else None,
            ExceptionsDocument.from_file(exceptions) if exceptions is not None else None,
            today=today,
        )

    def apply(self, report: Report) -> PolicyResult:
        """Evaluate ``report`` and attach the result as ``report.policy``."""
        report.policy = self.evaluate(report)
        return report.policy

    def evaluate(self, report: Report) -> PolicyResult:
        """Evaluate without changing ``report``."""
        findings = FindingIndex(report)
        listed = self.exceptions.exceptions if self.exceptions else []
        valid = [e for e in listed if e.expires >= self.today]
        expired = [e for e in listed if e.expires < self.today]

        accepted: dict[str, AcceptedRisk] = {}
        used: set[int] = set()
        for finding in findings:
            for i, exc in enumerate(valid):
                if not self.covers(exc.match, finding):
                    continue
                used.add(i)
                accepted.setdefault(
                    finding.id,
                    AcceptedRisk(
                        finding=finding.id,
                        kind=finding.kind.value,
                        vulnerability=finding.vulnerability,
                        package=finding.package,
                        exception=exc,
                    ),
                )
        unused = [e for i, e in enumerate(valid) if i not in used]

        rules: list[PolicyRuleResult] = []
        for rule in self.policy.rules if self.policy else []:
            matched = [f.id for f in findings if rule.matches(f.values)]
            rules.append(
                PolicyRuleResult(
                    id=rule.id,
                    action=rule.action,
                    description=rule.description,
                    matched=matched,
                    accepted=[m for m in matched if m in accepted],
                )
            )

        result = PolicyResult(
            evaluated_on=self.today,
            policy_file=self.policy.path if self.policy else None,
            policy_sha256=self.policy.sha256 if self.policy else None,
            exceptions_file=self.exceptions.path if self.exceptions else None,
            exceptions_sha256=self.exceptions.sha256 if self.exceptions else None,
            rules=rules,
            accepted=sorted(accepted.values(), key=lambda a: (a.kind, a.finding)),
            expired=expired,
            unused=unused,
        )
        self._judge(result)
        return result

    @staticmethod
    def covers(match: ExceptionMatch, finding: Finding) -> bool:
        """Whether an exception's ``match`` covers ``finding``.

        Every key given must match.  ``vuln`` only matches vulnerability findings, and a
        chain is only ever accepted by its own ``id``: accepting a CVE must not quietly
        accept every attack path built on it.
        """
        if match.id is not None and match.id != finding.id:
            return False
        if finding.kind is FindingKind.CHAIN and (match.id is None or match.vuln is not None):
            return False
        fields = Vocabulary.by_name()
        if match.vuln is not None and not fields["vuln"].test(
            frozenset({match.vuln}), finding.get("vuln")
        ):
            return False
        return match.purl is None or fields["purl"].test(
            frozenset({match.purl}), finding.get("purl")
        )

    @staticmethod
    def describe(match: ExceptionMatch) -> str:
        """``vuln=CVE-… purl=pkg:…`` for messages."""
        parts = [f"{k}={v}" for k, v in match.model_dump(exclude_none=True).items()]
        return " ".join(parts)

    def _judge(self, result: PolicyResult) -> None:
        """Set ``verdict`` and ``reasons``: fail beats warn beats pass."""
        fail = [
            f"exception {self.describe(exc.match)} (owner {exc.owner}) expired on "
            f"{exc.expires.isoformat()}"
            for exc in result.expired
        ]
        warn: list[str] = []
        for rule in result.rules:
            gating = [m for m in rule.matched if m not in set(rule.accepted)]
            if not gating or rule.action == "info":
                continue
            shown = ", ".join(gating[:MAX_IDS_IN_REASON])
            more = len(gating) - MAX_IDS_IN_REASON
            text = f"rule {rule.id} ({rule.action}) matched {len(gating)} finding(s): {shown}"
            text += f" and {more} more" if more > 0 else ""
            (fail if rule.action == "fail" else warn).append(text)
        warn += [
            f"exception {self.describe(exc.match)} (owner {exc.owner}) matches no finding"
            for exc in result.unused
        ]
        result.reasons = fail + warn
        result.verdict = "fail" if fail else "warn" if warn else "pass"
