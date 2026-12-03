"""Findings and the policy field vocabulary.

A *finding* is one thing a policy rule or an exception can talk about: an active
vulnerability match, an attack chain, a supply-chain finding or the distro EOL
finding.  :class:`FindingIndex` flattens a report into findings, and every
finding carries the values of the vocabulary fields that apply to it.

The vocabulary is small on purpose.  Each field names the native-schema
properties it reads; :meth:`Vocabulary.check` resolves them against
``Report.model_json_schema()`` so a renamed model field breaks loudly instead of
leaving the policy language behind.  Enum fields take their values from the
same schema.
"""

from __future__ import annotations

import functools
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from startup_sbom.errors import PolicyError
from startup_sbom.models import (
    AttackChain,
    Reachability,
    Report,
    Severity,
    SupplyChainFinding,
    Threat,
    Vulnerability,
)
from startup_sbom.policy.gate import ACTIVE_STATUSES
from startup_sbom.purls import PurlKey
from startup_sbom.report.native import (
    package_reachability,
    threats_by_vuln,
    vuln_reachability,
    vuln_severity,
)
from startup_sbom.threat.facts import GOAL_RANK, REMOTE
from startup_sbom.threat.reverse import threat_id_for

#: Supply-chain finding kind that becomes its own ``eol`` finding.
EOL_KIND = "eol_distro"


class FindingKind(StrEnum):
    VULNERABILITY = "vulnerability"
    CHAIN = "chain"
    SUPPLY_CHAIN = "supply_chain"
    EOL = "eol"


class FieldKind(StrEnum):
    FLAG = "true/false"
    AT_LEAST = "at least"
    ONE_OF = "one of"
    TEXT = "text"


def _norm(value: object) -> str:
    """Case- and dash-insensitive form of an enum-like value."""
    return str(value).strip().casefold().replace("-", "_")


@dataclass(frozen=True, slots=True)
class PolicyField:
    """One field a ``when:`` condition may test."""

    name: str
    kind: FieldKind
    sources: tuple[str, ...]  # native schema properties, as "Model.property"
    description: str
    applies_to: tuple[FindingKind, ...]
    enum: str | None = None  # $defs enum the values come from
    choices: tuple[str, ...] = ()  # values when no schema enum backs the field

    def allowed(self, schema: Mapping[str, Any]) -> tuple[str, ...]:
        """Allowed values of an enum-like field (empty for free text and numbers)."""
        if self.enum is not None:
            return tuple(str(v) for v in schema["$defs"][self.enum]["enum"])
        return self.choices

    def parse(self, raw: object, schema: Mapping[str, Any]) -> bool | float | frozenset[str]:
        """Validate a rule value and turn it into what :meth:`test` compares against."""
        if self.kind is FieldKind.FLAG:
            if not isinstance(raw, bool):
                raise PolicyError(f"{self.name} takes true or false, got {raw!r}")
            return raw
        if self.kind is FieldKind.AT_LEAST:
            if self.enum == "Severity":
                return float(self._severity(raw).rank)
            if isinstance(raw, bool) or not isinstance(raw, int | float):
                raise PolicyError(f"{self.name} takes a number, got {raw!r}")
            return float(raw)
        values = raw if isinstance(raw, list) else [raw]
        if not values or not all(isinstance(v, str | int | float) for v in values):
            raise PolicyError(f"{self.name} takes a value or a list of values, got {raw!r}")
        if isinstance(raw, bool) or any(isinstance(v, bool) for v in values):
            raise PolicyError(f"{self.name} takes text, got {raw!r}")
        allowed = self.allowed(schema)
        if self.kind is FieldKind.ONE_OF:
            known = {_norm(a) for a in allowed}
            bad = [str(v) for v in values if _norm(v) not in known]
            if bad:
                raise PolicyError(
                    f"{self.name}: unknown value(s) {', '.join(bad)} "
                    f"(allowed: {', '.join(allowed)})"
                )
            return frozenset(_norm(v) for v in values)
        if self.name == "purl" and any(PurlKey.parse(str(v)) is None for v in values):
            raise PolicyError(f"purl: not a valid package URL in {raw!r}")
        return frozenset(str(v).strip() for v in values)

    def test(self, wanted: bool | float | frozenset[str], actual: object) -> bool:
        """Whether a finding's value satisfies the condition (``None`` never does)."""
        if actual is None:
            return False
        if self.kind is FieldKind.FLAG:
            return actual is wanted
        if isinstance(wanted, bool | float):  # AT_LEAST thresholds are floats
            value = self._severity(actual).rank if self.enum == "Severity" else actual
            return isinstance(value, int | float) and float(value) >= wanted
        have = [str(a) for a in actual] if isinstance(actual, list | tuple) else [str(actual)]
        if self.kind is FieldKind.ONE_OF:
            return any(_norm(a) in wanted for a in have)
        if self.name == "purl":
            keys = [k for k in (PurlKey.parse(a) for a in have) if k is not None]
            patterns = [p for p in (PurlKey.parse(w) for w in wanted) if p is not None]
            return any(p.covers(k) for p in patterns for k in keys)
        if self.name == "vuln":
            return any(a.casefold() == w.casefold() for a in have for w in wanted)
        return any(a in wanted for a in have)

    def _severity(self, raw: object) -> Severity:
        try:
            return Severity(_norm(raw))
        except ValueError:
            allowed = ", ".join(s.value for s in Severity)
            raise PolicyError(
                f"{self.name}: unknown severity {raw!r} (allowed: {allowed})"
            ) from None


_ALL = tuple(FindingKind)
_VULN = (FindingKind.VULNERABILITY,)
_VULN_CHAIN = (FindingKind.VULNERABILITY, FindingKind.CHAIN)


class Vocabulary:
    """The fixed set of policy fields, checked against the native JSON schema."""

    FIELDS: tuple[PolicyField, ...] = (
        PolicyField(
            "finding_kind",
            FieldKind.ONE_OF,
            ("Report.vulnerabilities", "Report.attack_chains", "SupplyChain.findings"),
            "What the finding is.",
            _ALL,
            choices=tuple(FindingKind),
        ),
        PolicyField(
            "id",
            FieldKind.TEXT,
            ("Threat.id", "AttackChain.id", "SupplyChainFinding.id"),
            "Finding id: `threat-…`, `chain-…` or `SC-…`.",
            _ALL,
        ),
        PolicyField(
            "vuln",
            FieldKind.TEXT,
            ("Vulnerability.id", "Vulnerability.aliases", "AttackStep.vulnerability"),
            "Vulnerability id or alias (any step of a chain).",
            _VULN_CHAIN,
        ),
        PolicyField(
            "package",
            FieldKind.TEXT,
            ("Package.name", "Vulnerability.package_name"),
            "Package name.",
            _ALL,
        ),
        PolicyField(
            "purl",
            FieldKind.TEXT,
            ("Package.purl", "Vulnerability.package"),
            "Package URL; without a version it matches every version.",
            _ALL,
        ),
        PolicyField(
            "severity",
            FieldKind.ONE_OF,
            ("Vulnerability.severity", "SupplyChainFinding.severity", "AttackChain.score"),
            "Severity (a chain's comes from its score).",
            _ALL,
            enum="Severity",
        ),
        PolicyField(
            "severity_gte",
            FieldKind.AT_LEAST,
            ("Vulnerability.severity", "SupplyChainFinding.severity", "AttackChain.score"),
            "Severity at or above this level.",
            _ALL,
            enum="Severity",
        ),
        PolicyField(
            "kev",
            FieldKind.FLAG,
            ("Vulnerability.kev",),
            "Listed in CISA KEV (a chain: any of its vulnerabilities).",
            _VULN_CHAIN,
        ),
        PolicyField(
            "epss_gte",
            FieldKind.AT_LEAST,
            ("Vulnerability.epss",),
            "EPSS probability 0–1 at or above this (a chain: its highest).",
            _VULN_CHAIN,
        ),
        PolicyField(
            "reachable",
            FieldKind.FLAG,
            ("Threat.reachability",),
            "On an observed execution path (reachability other than `installed`).",
            _VULN_CHAIN,
        ),
        PolicyField(
            "reachability",
            FieldKind.ONE_OF,
            ("Threat.reachability",),
            "How the vulnerable package is reachable.",
            _VULN,
            enum="Reachability",
        ),
        PolicyField(
            "network_exposed",
            FieldKind.FLAG,
            ("Threat.network_exposed", "AttackChain.entry"),
            "Reachable from the network (a chain: it starts at `remote`).",
            _VULN_CHAIN,
        ),
        PolicyField(
            "ssvc",
            FieldKind.ONE_OF,
            ("SSVC.decision", "AttackChain.ssvc_decision"),
            "SSVC decision.",
            _VULN_CHAIN,
            enum="SSVCDecision",
        ),
        PolicyField(
            "chain_reaches",
            FieldKind.ONE_OF,
            ("AttackChain.goal",),
            "Goal of the chain, or of any chain the vulnerability is a step of.",
            _VULN_CHAIN,
            choices=tuple(sorted(GOAL_RANK)),
        ),
        PolicyField(
            "risk_gte",
            FieldKind.AT_LEAST,
            ("Threat.risk_score", "AttackChain.score"),
            "Risk score 0–100 at or above this.",
            _VULN_CHAIN,
        ),
        PolicyField(
            "fix_available",
            FieldKind.FLAG,
            ("Vulnerability.fixed_versions",),
            "A fixed version is published.",
            _VULN,
        ),
        PolicyField(
            "mitigated",
            FieldKind.FLAG,
            ("AttackChain.mitigated",),
            "A hardening setting weakens the chain.",
            (FindingKind.CHAIN,),
        ),
        PolicyField(
            "supply_chain_kind",
            FieldKind.TEXT,
            ("SupplyChainFinding.kind",),
            "Supply-chain finding kind, e.g. `third_party_repo`, `unsigned_package`.",
            (FindingKind.SUPPLY_CHAIN, FindingKind.EOL),
        ),
    )

    @classmethod
    @functools.cache
    def schema(cls) -> dict[str, Any]:
        """The native report JSON schema, checked against every field once."""
        schema = Report.model_json_schema()
        cls.check(schema)
        return schema

    @classmethod
    def check(cls, schema: Mapping[str, Any]) -> None:
        """Raise when a field reads a property or enum the schema does not have."""
        defs = schema.get("$defs", {})
        roots = {"Report": schema}
        for f in cls.FIELDS:
            for source in f.sources:
                model, _, prop = source.partition(".")
                node = roots.get(model) or defs.get(model)
                if node is None or prop not in node.get("properties", {}):
                    raise PolicyError(f"policy field {f.name} reads {source}, not in the schema")
            if f.enum is not None and "enum" not in defs.get(f.enum, {}):
                raise PolicyError(f"policy field {f.name} uses enum {f.enum}, not in the schema")

    @classmethod
    def by_name(cls) -> dict[str, PolicyField]:
        return {f.name: f for f in cls.FIELDS}

    @classmethod
    def markdown(cls) -> str:
        """The vocabulary as a Markdown table (``startup-sbom policy fields``, the docs)."""
        schema = cls.schema()
        kinds = len(FindingKind)
        rows = [
            "| Field | Takes | Applies to | Reads | Meaning |",
            "|---|---|---|---|---|",
        ]
        for f in cls.FIELDS:
            takes = f.kind.value
            allowed = f.allowed(schema)
            if allowed and f.kind is not FieldKind.TEXT:
                takes += ": " + ", ".join(f"`{a}`" for a in allowed)
            applies = (
                "all" if len(f.applies_to) == kinds else ", ".join(k.value for k in f.applies_to)
            )
            reads = ", ".join(f"`{s}`" for s in f.sources)
            rows.append(f"| `{f.name}` | {takes} | {applies} | {reads} | {f.description} |")
        return "\n".join(rows) + "\n"


@dataclass(slots=True)
class Finding:
    """One finding and the vocabulary values that apply to it."""

    kind: FindingKind
    id: str
    title: str
    vulnerability: str | None = None
    package: str | None = None  # Package.id
    values: dict[str, object] = field(default_factory=dict)

    def get(self, name: str) -> object:
        return self.values.get(name)


class FindingIndex:
    """Every finding of a report, built once and looked up by id."""

    def __init__(self, report: Report) -> None:
        self.report = report
        self.findings: list[Finding] = []
        self._pkgs = report.package_by_id()
        self._by_pair = threats_by_vuln(report)
        self._vulns = {(v.id, v.package): v for v in report.vulnerabilities}
        threat_pair = {t.id: (t.vulnerability, t.package) for t in report.threats}
        self._chains_by_pair: dict[tuple[str, str], list[AttackChain]] = {}
        for chain in report.attack_chains:
            for step in chain.steps:
                pair = threat_pair.get(step.threat or "")
                if pair is not None and chain not in self._chains_by_pair.get(pair, []):
                    self._chains_by_pair.setdefault(pair, []).append(chain)
        reach = package_reachability(report)
        for v in report.vulnerabilities:
            if v.status in ACTIVE_STATUSES:
                self.findings.append(self._vulnerability(v, reach))
        self.findings += [self._chain(c, threat_pair) for c in report.attack_chains]
        self.findings += [self._supply(f) for f in report.supply_chain.findings]
        self._by_id = {f.id: f for f in self.findings}

    def __iter__(self) -> Iterator[Finding]:
        return iter(self.findings)

    def get(self, finding_id: str) -> Finding | None:
        return self._by_id.get(finding_id)

    # ------------------------------------------------------------------ builders
    def _package_values(
        self, package_ids: Iterable[str], fallback_name: str | None = None
    ) -> dict[str, object]:
        names: list[str] = []
        purls: list[str] = []
        for pid in package_ids:
            pkg = self._pkgs.get(pid)
            names.append(pkg.name if pkg else (fallback_name or pid))
            purls.append((pkg.purl if pkg else None) or pid)
        return {"package": names, "purl": purls}

    def _vulnerability(self, v: Vulnerability, reach: dict[str, Reachability]) -> Finding:
        pair = (v.id, v.package)
        threats = self._by_pair.get(pair, [])
        best: Threat | None = threats[0] if threats else None
        level = vuln_reachability(self.report, v, threats=self._by_pair, pkg_reach=reach)
        chains = self._chains_by_pair.get(pair, [])
        values: dict[str, object] = {
            "finding_kind": FindingKind.VULNERABILITY.value,
            "vuln": [v.id, *v.aliases],
            **self._package_values([v.package], v.package_name),
            "severity": vuln_severity(v).value,
            "severity_gte": vuln_severity(v).value,
            "kev": v.kev is not None,
            "epss_gte": v.epss,
            "reachable": level is not Reachability.INSTALLED,
            "reachability": level.value,
            "network_exposed": (
                best.network_exposed if best else level is Reachability.NETWORK_SERVICE
            ),
            "ssvc": best.ssvc.decision.value if best and best.ssvc else None,
            "chain_reaches": sorted({c.goal for c in chains}),
            "risk_gte": best.risk_score if best else None,
            "fix_available": bool(v.fixed_versions),
        }
        fid = threat_id_for(v.id, v.package)
        values["id"] = fid
        title = f"{v.id} in {v.package_name} {v.installed_version}"
        return Finding(FindingKind.VULNERABILITY, fid, title, v.id, v.package, values)

    def _chain(self, chain: AttackChain, threat_pair: dict[str, tuple[str, str]]) -> Finding:
        pairs = [threat_pair[s.threat] for s in chain.steps if s.threat in threat_pair]
        vulns = [self._vulns[p] for p in pairs if p in self._vulns]
        epss = [v.epss for v in vulns if v.epss is not None]
        severity = Severity.from_score(chain.score / 10.0).value
        values: dict[str, object] = {
            "finding_kind": FindingKind.CHAIN.value,
            "id": chain.id,
            "vuln": sorted({s.vulnerability for s in chain.steps if s.vulnerability}),
            **self._package_values(dict.fromkeys(p[1] for p in pairs)),
            "severity": severity,
            "severity_gte": severity,
            "kev": any(v.kev is not None for v in vulns),
            "epss_gte": max(epss) if epss else None,
            "reachable": True,
            "network_exposed": chain.entry == REMOTE,
            "ssvc": chain.ssvc_decision.value,
            "chain_reaches": [chain.goal],
            "risk_gte": chain.score,
            "mitigated": chain.mitigated,
        }
        title = f"{chain.entry} -> {chain.goal} (score {chain.score:.1f})"
        return Finding(FindingKind.CHAIN, chain.id, title, values=values)

    def _supply(self, f: SupplyChainFinding) -> Finding:
        kind = FindingKind.EOL if f.kind == EOL_KIND else FindingKind.SUPPLY_CHAIN
        package = f.subject if f.subject in self._pkgs else None
        values: dict[str, object] = {
            "finding_kind": kind.value,
            "id": f.id,
            "severity": f.severity.value,
            "severity_gte": f.severity.value,
            "supply_chain_kind": f.kind,
        }
        if package is not None:
            values |= self._package_values([package])
        return Finding(kind, f.id, f.title, package=package, values=values)
