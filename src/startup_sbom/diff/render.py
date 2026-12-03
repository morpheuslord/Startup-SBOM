"""Diff output formats: Markdown (PR comments, job summaries) and JSON.

The diff takes two reports, not one, so it keeps this small registry instead of
going through ``report/writer.py``; files are still written with the shared
:func:`~startup_sbom.report.writer.atomic_write`.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from startup_sbom.diff.engine import ChainRef, Regression, ReportDiff, ServiceRef, VulnRef
from startup_sbom.report.markdown import md, table

#: Hidden marker at the top of the Markdown, used to find the sticky PR comment.
COMMENT_MARKER = "<!-- startup-sbom-diff -->"
#: Rows shown per table before "N more in diff.json".
MAX_ROWS = 50
#: GitHub refuses comments over 65 536 characters; stay well below.
MAX_MARKDOWN_CHARS = 60_000


class MarkdownDiff:
    """Renders a :class:`ReportDiff` as GitHub-flavoured Markdown, most important first."""

    def __init__(self, diff: ReportDiff) -> None:
        self.diff = diff
        self.out: list[str] = []

    def render(self) -> str:
        d = self.diff
        self.out = [
            COMMENT_MARKER,
            "## Startup-SBOM diff",
            "",
            f"`{md(d.old.target)}` (scan {md(d.old.scan_id)}) → "
            f"`{md(d.new.target)}` (scan {md(d.new.scan_id)})",
            "",
        ]
        if d.empty:
            self.out += ["No changes between the two scans.", ""]
            return "\n".join(self.out)
        counts = [(k, n) for k, n in d.counts().items() if n]
        self.out += [*table(["Change", "Count"], [[md(k), str(n)] for k, n in counts]), ""]
        self._chains("New attack chains", d.attack_chains.new)
        self._services("Services newly started automatically", d.services.newly_started)
        self._services("Services newly network-exposed", d.services.newly_exposed)
        self._vulns("New vulnerabilities", d.vulnerabilities.new)
        self._vulns("Newly KEV-listed", d.vulnerabilities.kev_new)
        self._section(
            "SSVC changes",
            ["Vulnerability", "Package", "Before", "After"],
            [
                [
                    md(c.vulnerability),
                    md(c.package_name),
                    md(c.old or "-"),
                    f"**{md(c.new or '-')}**" if c.escalated else md(c.new or "-"),
                ]
                for c in d.vulnerabilities.ssvc_changes
            ],
        )
        self._regressions("Hardening regressions", d.hardening_regressions)
        self._section(
            "New supply-chain findings",
            ["Severity", "Kind", "Subject", "Finding"],
            [
                [md(f.severity), md(f.kind), md(f.subject, 120), md(f.title, 200)]
                for f in d.provenance.new_findings
            ],
        )
        self._regressions("Package provenance changes", d.provenance.packages)
        self._vulns("Fixed vulnerabilities", d.vulnerabilities.fixed)
        self._chains("Removed attack chains", d.attack_chains.removed)
        self._services("Services no longer started", d.services.no_longer_started)
        self._services("Services no longer network-exposed", d.services.no_longer_exposed)
        self._section(
            "Resolved supply-chain findings",
            ["Severity", "Kind", "Subject", "Finding"],
            [
                [md(f.severity), md(f.kind), md(f.subject, 120), md(f.title, 200)]
                for f in d.provenance.resolved_findings
            ],
        )
        self._packages()
        text = "\n".join(self.out)
        if len(text) > MAX_MARKDOWN_CHARS:
            cut = text.rfind("\n", 0, MAX_MARKDOWN_CHARS)
            text = text[: cut if cut > 0 else MAX_MARKDOWN_CHARS]
            text += "\n\n_Diff truncated to fit a comment; see diff.json for everything._\n"
        return text

    # ------------------------------------------------------------------ pieces
    def _section(
        self, title: str, headers: Sequence[str], rows: list[list[str]], *, fold: bool = False
    ) -> None:
        if not rows:
            return
        shown = rows[:MAX_ROWS]
        body = table(headers, shown)
        if len(rows) > MAX_ROWS:
            body += ["", f"_{len(rows) - MAX_ROWS} more in diff.json._"]
        if fold:
            self.out += [
                f"<details><summary>{md(title)} ({len(rows)})</summary>",
                "",
                *body,
                "",
                "</details>",
                "",
            ]
        else:
            self.out += [f"### {md(title)} ({len(rows)})", "", *body, ""]

    def _chains(self, title: str, chains: list[ChainRef]) -> None:
        self._section(
            title,
            ["Chain", "Path", "Score", "SSVC", "Steps"],
            [
                [
                    md(c.id),
                    f"{md(c.entry)} → {md(c.goal)}" + (" (mitigated)" if c.mitigated else ""),
                    f"{c.score:.1f}",
                    md(c.ssvc),
                    md("; ".join(c.steps), 400),
                ]
                for c in chains
            ],
        )

    def _services(self, title: str, services: list[ServiceRef]) -> None:
        self._section(
            title,
            ["Service", "Activation", "User", "Listens", "Packages"],
            [
                [
                    md(s.id),
                    md(", ".join(s.activation) or "-"),
                    md(s.user),
                    md(", ".join(s.listens) or "-", 160),
                    md(", ".join(s.packages) or "-", 160),
                ]
                for s in services
            ],
        )

    def _vulns(self, title: str, vulns: list[VulnRef]) -> None:
        self._section(
            title,
            ["Vulnerability", "Package", "Severity", "SSVC", "KEV", "EPSS", "Status"],
            [
                [
                    md(v.id),
                    md(f"{v.package_name} {v.version}"),
                    md(v.severity),
                    md(v.ssvc or "-"),
                    "yes" if v.kev else "",
                    "-" if v.epss is None else f"{v.epss * 100:.1f}%",
                    md(v.status) + (" (accepted risk)" if v.accepted else ""),
                ]
                for v in vulns
            ],
        )

    def _regressions(self, title: str, items: list[Regression]) -> None:
        self._section(
            title,
            ["Subject", "Setting", "Before", "After"],
            [[md(r.subject, 120), md(r.field), md(r.old or "-"), md(r.new)] for r in items],
        )

    def _packages(self) -> None:
        p = self.diff.packages
        self._section(
            "Packages added",
            ["Package", "Version"],
            [[md(x.name), md(x.version)] for x in p.added],
            fold=True,
        )
        self._section(
            "Packages removed",
            ["Package", "Version"],
            [[md(x.name), md(x.version)] for x in p.removed],
            fold=True,
        )
        self._section(
            "Package versions changed",
            ["Package", "Before", "After"],
            [[md(x.name), md(x.old_version), md(x.new_version)] for x in p.changed],
            fold=True,
        )


def render_markdown_diff(diff: ReportDiff) -> str:
    return MarkdownDiff(diff).render()


def render_json_diff(diff: ReportDiff) -> str:
    return diff.model_dump_json(indent=2) + "\n"


@dataclass(frozen=True, slots=True)
class DiffFormat:
    name: str
    default_filename: str
    render: Callable[[ReportDiff], str]


DIFF_FORMATS: dict[str, DiffFormat] = {
    f.name: f
    for f in (
        DiffFormat("markdown", "diff.md", render_markdown_diff),
        DiffFormat("json", "diff.json", render_json_diff),
    )
}
