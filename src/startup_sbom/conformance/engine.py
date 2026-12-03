"""Evaluate profiles against the SBOMs of a scan and render ``conformance.json`` / Markdown."""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from startup_sbom.conformance.checks import Level, Outcome, Status
from startup_sbom.conformance.facts import READERS, SbomFacts
from startup_sbom.conformance.profiles import PROFILES, Profile, Requirement
from startup_sbom.errors import OutputError
from startup_sbom.models import Report
from startup_sbom.report.markdown import md, table
from startup_sbom.report.native import RenderOptions, iso_z, timestamp
from startup_sbom.report.writer import atomic_write, render

FORMAT_VERSION = "1"  # bump on any incompatible change to conformance.json
JSON_FILENAME = "conformance.json"
MARKDOWN_FILENAME = "conformance.md"
DEFAULT_SBOM_FORMAT = "cyclonedx"
_STATUS_LABEL = {
    Status.MET: "met",
    Status.NOT_MET: "not met",
    Status.NOT_APPLICABLE: "not applicable to an analysed SBOM",
}


@dataclass(frozen=True, slots=True)
class RequirementResult:
    """One requirement judged against one SBOM."""

    requirement: Requirement
    outcome: Outcome
    field_path: str

    @property
    def strict_failure(self) -> bool:
        """A MUST that this SBOM could meet but does not."""
        return self.outcome.status is Status.NOT_MET and self.requirement.level is Level.MUST

    def to_json(self) -> dict[str, Any]:
        r, o = self.requirement, self.outcome
        out: dict[str, Any] = {
            "id": r.id,
            "title": r.title,
            "section": r.section,
            "level": r.level.value,
            "status": o.status.value,
            "fieldPath": self.field_path,
            "detail": o.detail,
        }
        if o.total is not None:
            out["coverage"] = {"covered": o.covered, "total": o.total}
        if o.examples:
            out["missingIn"] = list(o.examples)
        return out


@dataclass(frozen=True, slots=True)
class ProfileResult:
    """A profile judged against one SBOM document."""

    profile: Profile
    sbom_format: str
    facts: SbomFacts
    results: tuple[RequirementResult, ...]

    @classmethod
    def judge(
        cls, profile: Profile, sbom_format: str, facts: SbomFacts, report: Report
    ) -> ProfileResult:
        """Run every requirement of ``profile`` against ``facts``."""
        return cls(
            profile,
            sbom_format,
            facts,
            tuple(
                RequirementResult(
                    req, req.check.evaluate(facts, report), req.check.field_path(facts)
                )
                for req in profile.requirements
            ),
        )

    def count(self, status: Status) -> int:
        return sum(1 for r in self.results if r.outcome.status is status)

    @property
    def strict_failures(self) -> list[RequirementResult]:
        return [r for r in self.results if r.strict_failure]

    def to_json(self) -> dict[str, Any]:
        p = self.profile
        return {
            "profile": p.id,
            "title": p.title,
            "source": {
                "title": p.source,
                "version": p.version,
                "published": p.published,
                "url": p.url,
            },
            "sbom": {"format": self.sbom_format, "spec": self.facts.label},
            "summary": {s.value: self.count(s) for s in Status},
            "strictPass": not self.strict_failures,
            "requirements": [r.to_json() for r in self.results],
        }


class ConformanceReport:
    """Results of every requested profile against every evaluated SBOM."""

    def __init__(self, report: Report, results: Sequence[ProfileResult]) -> None:
        self.report = report
        self.results = list(results)

    @property
    def strict_failures(self) -> list[tuple[ProfileResult, RequirementResult]]:
        """MUST requirements that could be met but are not, across all profiles."""
        return [(p, r) for p in self.results for r in p.strict_failures]

    def failure_lines(self) -> list[str]:
        """One console line per strict failure (empty when the strict check passes)."""
        return [
            f"conformance: {p.profile.id} ({p.facts.label}) {r.requirement.id} "
            f"{r.requirement.title}: {r.outcome.detail}"
            for p, r in self.strict_failures
        ]

    def to_json(self) -> str:
        md_ = self.report.metadata
        doc = {
            "format": "startup-sbom-conformance",
            "formatVersion": FORMAT_VERSION,
            "tool": {"name": md_.tool, "version": md_.tool_version},
            "scanId": md_.scan_id,
            "generated": iso_z(timestamp(self.report)),
            "target": {"kind": md_.target.kind, "reference": md_.target.reference},
            "sbomKind": "analysed",
            "statuses": {s.value: _STATUS_LABEL[s] for s in Status},
            "profiles": [p.to_json() for p in self.results],
        }
        return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"

    def to_markdown(self) -> str:
        """A Markdown section (``## SBOM conformance``) for reports and job summaries."""
        lines = [
            "## SBOM conformance",
            "",
            "Startup-SBOM writes *analysed* SBOMs of a system, not a manufacturer's delivery "
            "SBOM. Requirements marked *not applicable* cannot be met from a filesystem scan "
            "(they need the SBOM author, the manufacturer or a build); nothing is filled in "
            "to pass them.",
        ]
        for p in self.results:
            prof = p.profile
            lines += [
                "",
                f"### {md(prof.title)} ({md(prof.version)}): {md(p.facts.label)}",
                "",
                f"Source: [{md(prof.source)}]({prof.url}), published {prof.published}. "
                f"Met {p.count(Status.MET)}, not met {p.count(Status.NOT_MET)}, "
                f"not applicable {p.count(Status.NOT_APPLICABLE)}.",
                "",
            ]
            rows = [
                [
                    md(r.requirement.id),
                    md(r.requirement.title, 120),
                    md(r.requirement.section),
                    r.requirement.level.value.upper(),
                    _STATUS_LABEL[r.outcome.status],
                    md(r.field_path, 300),
                    md(_detail(r.outcome), 400),
                ]
                for r in p.results
            ]
            lines += table(
                ["ID", "Requirement", "Section", "Level", "Status", "Field", "Detail"], rows
            )
        return "\n".join(lines) + "\n"

    def write(self, out_dir: Path) -> list[Path]:
        """Write ``conformance.json`` and ``conformance.md`` atomically into ``out_dir``."""
        return [
            atomic_write(out_dir / JSON_FILENAME, self.to_json()),
            atomic_write(out_dir / MARKDOWN_FILENAME, self.to_markdown()),
        ]


def _detail(o: Outcome) -> str:
    if o.examples:
        return f"{o.detail} (e.g. {', '.join(o.examples)})"
    return o.detail


def sbom_formats(chosen: Iterable[str]) -> list[str]:
    """SBOM formats to judge: those requested, else the default CycloneDX."""
    picked = [f for f in dict.fromkeys(chosen) if f in READERS]
    return picked or [DEFAULT_SBOM_FORMAT]


def evaluate(
    report: Report,
    profiles: Iterable[str],
    formats: Iterable[str] = (),
    options: RenderOptions | None = None,
) -> ConformanceReport:
    """Judge ``report``'s SBOM(s) in ``formats`` against each profile in ``profiles``."""
    wanted = list(dict.fromkeys(profiles))
    unknown = [p for p in wanted if p not in PROFILES]
    if unknown:
        raise OutputError(
            f"unknown conformance profile(s) {', '.join(unknown)} "
            f"(choose from {', '.join(PROFILES)})"
        )
    opts = options or RenderOptions()
    results = []
    for fmt in sbom_formats(formats):
        facts = READERS[fmt].read(json.loads(render(report, fmt, opts)))
        results += [ProfileResult.judge(PROFILES[pid], fmt, facts, report) for pid in wanted]
    return ConformanceReport(report, results)
