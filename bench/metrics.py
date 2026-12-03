"""The benchmark's metric core: pure computations, no Docker and no network.

Everything here works on plain sets and small pydantic models so it can be unit
tested in isolation (``tests/bench``) and re-run later from the committed result files.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import combinations

from pydantic import BaseModel, ConfigDict, computed_field

from startup_sbom.models import Report, SSVCDecision
from startup_sbom.threat.reverse import SKIP_STATUS
from startup_sbom.vulns.normalize import embedded_cve, is_cve

#: Package types that come from the distro's package database.
OS_PACKAGE_TYPES = frozenset({"deb", "rpm", "apk", "alpm"})
#: SSVC decisions Startup-SBOM asks a human to act on (same set as ``--fail-on attend``).
ACTIONABLE_DECISIONS = frozenset({SSVCDecision.ACT, SSVCDecision.ATTEND})
#: How many missing/extra package names a comparison keeps for the write-up.
NAME_SAMPLE = 25


def ratio(part: int, whole: int) -> float | None:
    """``part / whole`` rounded for reports, or ``None`` when there is nothing to divide."""
    return round(part / whole, 4) if whole else None


class _Result(BaseModel):
    # Computed shares (recall, precision) are written out for readers and recomputed
    # on load, so those keys are ignored when a result file is read back.
    model_config = ConfigDict(extra="ignore", frozen=True)


# --------------------------------------------------------------------------- packages
@dataclass(frozen=True, slots=True, order=True)
class PackageRef:
    """One installed OS package as ``(name, version)``, version normalised."""

    name: str
    version: str

    @classmethod
    def of(cls, name: str, version: str, *, fold: bool = False) -> PackageRef:
        """Build a ref, dropping a zero epoch so ``0:1.2-3`` equals ``1.2-3``.

        ``fold`` is for language packages, whose names tools spell differently
        (``PyYAML`` / ``pyyaml``, ``typing_extensions`` / ``typing-extensions``).
        """
        v = version.strip()
        if v.startswith("0:"):
            v = v[2:]
        name = name.strip()
        if fold:
            name = name.lower().replace("_", "-")
        return cls(name, v)


class PackageSet:
    """A set of installed OS packages, as one tool (or the package DB) sees them."""

    def __init__(self, refs: Iterable[PackageRef] = ()) -> None:
        self.refs: frozenset[PackageRef] = frozenset(r for r in refs if r.name)

    def __len__(self) -> int:
        return len(self.refs)

    @property
    def names(self) -> frozenset[str]:
        return frozenset(r.name for r in self.refs)

    def __or__(self, other: PackageSet) -> PackageSet:
        return PackageSet(self.refs | other.refs)

    def compare(self, found: PackageSet) -> PackageComparison:
        """Compare what a tool ``found`` against this set taken as the ground truth."""
        exact = self.refs & found.refs
        truth_names, found_names = self.names, found.names
        exact_names = {r.name for r in exact}
        mismatched = (truth_names & found_names) - exact_names
        missing = sorted(truth_names - found_names)
        extra = sorted(found_names - truth_names)
        return PackageComparison(
            truth=len(truth_names),
            found=len(found_names),
            exact=len(exact_names),
            version_mismatch=len(mismatched),
            missing=len(missing),
            extra=len(extra),
            missing_names=missing[:NAME_SAMPLE],
            extra_names=extra[:NAME_SAMPLE],
            mismatch_names=sorted(mismatched)[:NAME_SAMPLE],
        )


class PackageComparison(_Result):
    """Packages a tool found against the package-DB ground truth (counted by name)."""

    truth: int
    found: int
    exact: int  # same name and same version
    version_mismatch: int  # same name, different version string
    missing: int  # in the package DB, not reported by the tool
    extra: int  # reported by the tool, not in the package DB
    missing_names: list[str] = []
    extra_names: list[str] = []
    mismatch_names: list[str] = []

    @computed_field  # type: ignore[prop-decorator]
    @property
    def recall(self) -> float | None:
        """Share of ground-truth packages found with the exact version."""
        return ratio(self.exact, self.truth)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def precision(self) -> float | None:
        """Share of reported OS packages that exist in the DB with that version."""
        return ratio(self.exact, self.found)


# --------------------------------------------------------------------------- findings
def vuln_keys(primary: str, aliases: Iterable[str] = ()) -> frozenset[str]:
    """Identity of one finding for cross-tool comparison.

    The CVE ids named by the finding (its own id, aliases, ``DEBIAN-CVE-*`` style ids);
    when it names no CVE at all, its own id (``GHSA-*``, ``ALAS-*``...).
    """
    cves = set()
    for ident in (s.strip() for s in (primary, *aliases)):
        if is_cve(ident):
            cves.add(ident)
        elif (inner := embedded_cve(ident)) is not None:
            cves.add(inner)
    return frozenset(cves) if cves else frozenset({primary.strip()})


@dataclass(frozen=True, slots=True)
class Finding:
    """One vulnerability match as a tool reported it."""

    tool: str
    package: str
    version: str
    vuln_id: str
    keys: frozenset[str]
    severity: str = "unknown"


class FindingSet:
    """All matches one tool reported for one image."""

    def __init__(self, tool: str, findings: Iterable[Finding] = ()) -> None:
        self.tool = tool
        self.findings: list[Finding] = list(findings)

    def __len__(self) -> int:
        return len(self.findings)

    @property
    def keys(self) -> frozenset[str]:
        """Distinct vulnerability identities (CVE-level) across all matches."""
        out: set[str] = set()
        for f in self.findings:
            out |= f.keys
        return frozenset(out)

    def summary(self) -> FindingSummary:
        severities = Counter(f.severity.lower() or "unknown" for f in self.findings)
        return FindingSummary(
            raw_matches=len(self.findings),
            unique_vulns=len(self.keys),
            by_severity=dict(sorted(severities.items())),
        )


class FindingSummary(_Result):
    raw_matches: int = 0  # (package, vulnerability) pairs as the tool reported them
    unique_vulns: int = 0  # distinct CVE-level identities
    by_severity: dict[str, int] = {}


# --------------------------------------------------------------------------- overlap
class Overlap(_Result):
    """How the tools' CVE-level identity sets intersect for one image."""

    tools: list[str]
    unique: dict[str, int]  # identities per tool
    only: dict[str, int]  # identities only this tool reported
    pairwise: dict[str, int]  # "a & b" -> shared identities
    all_tools: int  # identities every tool reported
    union: int

    @classmethod
    def compute(cls, sets: Mapping[str, frozenset[str]]) -> Overlap:
        tools = sorted(sets)
        union: frozenset[str] = frozenset().union(*sets.values()) if sets else frozenset()
        common = frozenset.intersection(*sets.values()) if sets else frozenset()
        only = {}
        for tool in tools:
            others: frozenset[str] = frozenset().union(*(sets[t] for t in tools if t != tool))
            only[tool] = len(sets[tool] - others)
        return cls(
            tools=tools,
            unique={t: len(sets[t]) for t in tools},
            only=only,
            pairwise={f"{a} & {b}": len(sets[a] & sets[b]) for a, b in combinations(tools, 2)},
            all_tools=len(common),
            union=len(union),
        )


# --------------------------------------------------------------------------- KEV
class KevRecall(_Result):
    """KEV CVEs the other tools found, and how many of them the subject also found.

    The brief's rule: every KEV CVE another tool correctly finds must also be found.
    ``missed`` lists the ones the subject did not report, for manual review (the other
    tool's match may itself be a false positive; the labelling sheet settles that).
    """

    subject: str
    reference: int  # KEV CVEs reported by at least one other tool
    found: int  # ... of which the subject also reported
    subject_kev: int  # KEV CVEs the subject reported in total
    missed: list[str] = []
    subject_only: list[str] = []

    @computed_field  # type: ignore[prop-decorator]
    @property
    def recall(self) -> float | None:
        return ratio(self.found, self.reference)

    @classmethod
    def compute(
        cls,
        subject: str,
        sets: Mapping[str, frozenset[str]],
        kev: frozenset[str],
    ) -> KevRecall:
        mine = sets.get(subject, frozenset()) & kev
        others: frozenset[str] = frozenset().union(
            *(ids for tool, ids in sets.items() if tool != subject)
        )
        reference = others & kev
        return cls(
            subject=subject,
            reference=len(reference),
            found=len(reference & mine),
            subject_kev=len(mine),
            missed=sorted(reference - mine),
            subject_only=sorted(mine - reference),
        )


# --------------------------------------------------------------------------- triage
class TriageSummary(_Result):
    """What Startup-SBOM's reachability + SSVC triage left for a human to look at."""

    threats: int = 0
    act: int = 0
    attend: int = 0
    actionable_vulns: int = 0  # distinct CVE-level identities with an Act/Attend threat
    actionable_kev: int = 0
    by_reachability: dict[str, int] = {}

    @classmethod
    def from_report(cls, report: Report, kev: frozenset[str] = frozenset()) -> TriageSummary:
        vulns = {v.id: v for v in report.vulnerabilities}
        decisions = Counter(t.ssvc.decision for t in report.threats if t.ssvc is not None)
        actionable: set[str] = set()
        for threat in report.threats:
            if threat.ssvc is None or threat.ssvc.decision not in ACTIONABLE_DECISIONS:
                continue
            vuln = vulns.get(threat.vulnerability)
            actionable |= vuln_keys(threat.vulnerability, vuln.aliases if vuln else ())
        reach = Counter(t.reachability.value for t in report.threats)
        return cls(
            threats=len(report.threats),
            act=decisions[SSVCDecision.ACT],
            attend=decisions[SSVCDecision.ATTEND],
            actionable_vulns=len(actionable),
            actionable_kev=len(actionable & kev),
            by_reachability=dict(sorted(reach.items())),
        )


def report_findings(report: Report, tool: str = "startup-sbom") -> FindingSet:
    """Startup-SBOM's raw matches: every vulnerability not marked fixed/not affected."""
    return FindingSet(
        tool,
        (
            Finding(
                tool=tool,
                package=v.package_name,
                version=v.installed_version,
                vuln_id=v.id,
                keys=vuln_keys(v.id, v.aliases),
                severity=v.severity.value,
            )
            for v in report.vulnerabilities
            if v.status not in SKIP_STATUS
        ),
    )


def report_packages(report: Report) -> tuple[PackageSet, PackageSet]:
    """OS packages and language packages Startup-SBOM reported."""
    os_refs: list[PackageRef] = []
    language: list[PackageRef] = []
    for p in report.packages:
        if p.type.value in OS_PACKAGE_TYPES:
            os_refs.append(PackageRef.of(p.name, p.version))
        else:
            language.append(PackageRef.of(p.name, p.version, fold=True))
    return PackageSet(os_refs), PackageSet(language)
