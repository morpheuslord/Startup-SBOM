"""Requirement checks: each one looks at :class:`SbomFacts` and returns an :class:`Outcome`.

Three outcomes exist and none is ever guessed:

* ``met``: the SBOM carries the field (for per-component fields: every component does);
* ``not_met``: an analysed SBOM could carry it, but this one does not;
* ``not_applicable``: the requirement cannot be met from a filesystem scan (it needs the
  SBOM author, the manufacturer, a build, or a process), or it is optional and absent.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from startup_sbom.conformance.facts import SbomFacts
from startup_sbom.models import Report

MAX_EXAMPLES = 5


class Status(StrEnum):
    """Result of one requirement."""

    MET = "met"
    NOT_MET = "not_met"
    NOT_APPLICABLE = "not_applicable"


class Level(StrEnum):
    """Obligation level as the source document states it."""

    MUST = "must"
    SHOULD = "should"
    MAY = "may"


@dataclass(frozen=True, slots=True)
class Outcome:
    """What a check found: status, a plain explanation and, per component, the coverage."""

    status: Status
    detail: str
    covered: int | None = None
    total: int | None = None
    examples: tuple[str, ...] = ()


class Check(ABC):
    """One test against the facts of an SBOM; ``keys`` name the facts it reads."""

    keys: tuple[str, ...] = ()

    @abstractmethod
    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        """Decide the outcome for ``facts`` (``report`` gives scan context)."""

    def field_path(self, facts: SbomFacts) -> str:
        """The field path(s) this check reads, in the format of ``facts``."""
        return "; ".join(facts.path(k) for k in self.keys)


class DocumentField(Check):
    """A document-level fact must have a value."""

    def __init__(self, key: str, what: str) -> None:
        self.keys = (key,)
        self.what = what

    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        value = getattr(facts, self.keys[0])
        if value:
            shown = ", ".join(value) if isinstance(value, list) else str(value)
            if isinstance(value, bool):
                shown = "present"
            return Outcome(Status.MET, f"{self.what}: {shown}")
        return Outcome(Status.NOT_MET, f"{facts.label} carries no {self.what}")


class ComponentField(Check):
    """Every component must carry a fact; ``allow_unknown`` accepts an explicit "unknown"."""

    def __init__(self, key: str, what: str, *, allow_unknown: bool = False) -> None:
        self.keys = (key,)
        self.what = what
        self.allow_unknown = allow_unknown

    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        key = self.keys[0]
        comps = facts.components
        if not comps:
            return Outcome(Status.NOT_MET, "the SBOM lists no components", 0, 0)
        unknown = [c for c in comps if not c.has(key) and key in c.unknown]
        missing = [
            c.label
            for c in comps
            if not c.has(key) and not (self.allow_unknown and key in c.unknown)
        ]
        covered = len(comps) - len(missing)
        if not missing:
            note = f" ({len(unknown)} explicitly marked unknown)" if unknown else ""
            return Outcome(
                Status.MET,
                f"all {len(comps)} components have {self.what}{note}",
                covered,
                len(comps),
            )
        return Outcome(
            Status.NOT_MET,
            f"{len(missing)} of {len(comps)} components lack {self.what}",
            covered,
            len(comps),
            tuple(sorted(missing)[:MAX_EXAMPLES]),
        )


class FormatAccepted(Check):
    """The SBOM format (and minimum version) must be one the source accepts."""

    keys = ("format",)

    def __init__(self, accepted: Mapping[str, str | None]) -> None:
        self.accepted = dict(accepted)

    @staticmethod
    def _version(text: str) -> tuple[int, ...]:
        parts = []
        for p in text.split("."):
            if not p.isdigit():
                break
            parts.append(int(p))
        return tuple(parts)

    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        if facts.format_name not in self.accepted:
            return Outcome(Status.NOT_MET, f"{facts.label} is not an accepted format")
        minimum = self.accepted[facts.format_name]
        if minimum and self._version(facts.format_version) < self._version(minimum):
            return Outcome(
                Status.NOT_MET,
                f"{facts.label} is older than the required {facts.format_name} {minimum}",
            )
        return Outcome(Status.MET, f"{facts.label} (machine-readable JSON)")


class VulnerabilitiesDocumented(Check):
    """Vulnerabilities were looked up and the SBOM format can carry them."""

    keys = ("vulnerabilities",)

    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        sources = report.metadata.coverage.vulnerability_sources
        if not sources:
            return Outcome(Status.NOT_MET, "no vulnerability source was consulted in this scan")
        if facts.vulnerabilities is None:
            return Outcome(
                Status.NOT_MET,
                f"{facts.label} cannot carry vulnerabilities; use CycloneDX or SPDX 3.0.1",
            )
        return Outcome(
            Status.MET,
            f"{facts.vulnerabilities} vulnerability entries from {', '.join(sorted(sources))}",
        )


class Practice(Check):
    """A process duty of the SBOM author or manufacturer; a document cannot show it."""

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        return Outcome(Status.NOT_APPLICABLE, self.reason)

    def field_path(self, facts: SbomFacts) -> str:
        return "(process requirement)"


class AllOf(Check):
    """Met only when every inner check is met."""

    def __init__(self, *checks: Check) -> None:
        self.checks = checks
        self.keys = tuple(k for c in checks for k in c.keys)

    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        outcomes = [c.evaluate(facts, report) for c in self.checks]
        status = Status.MET
        for o in outcomes:
            if o.status is Status.NOT_MET:
                status = Status.NOT_MET
            elif o.status is Status.NOT_APPLICABLE and status is Status.MET:
                status = Status.NOT_APPLICABLE
        first = next((o for o in outcomes if o.covered is not None), None)
        return Outcome(
            status,
            "; ".join(o.detail for o in outcomes),
            first.covered if first else None,
            first.total if first else None,
            tuple(e for o in outcomes for e in o.examples)[:MAX_EXAMPLES],
        )


class Relaxed(Check):
    """Wraps a check whose shortfall is not a failure of this SBOM.

    Used for fields a filesystem scan cannot know (the SBOM author, a SHA-512 of the
    original package archive, a concluded licence) and for "if it exists" / optional
    fields.  If the SBOM has the field anyway the result is ``met``; otherwise it is
    ``not_applicable`` with ``reason`` and what was found.
    """

    def __init__(self, inner: Check, reason: str) -> None:
        self.inner = inner
        self.reason = reason
        self.keys = inner.keys

    def evaluate(self, facts: SbomFacts, report: Report) -> Outcome:
        found = self.inner.evaluate(facts, report)
        if found.status is Status.MET:
            return found
        return Outcome(
            Status.NOT_APPLICABLE,
            f"{self.reason} ({found.detail})",
            found.covered,
            found.total,
            found.examples,
        )
