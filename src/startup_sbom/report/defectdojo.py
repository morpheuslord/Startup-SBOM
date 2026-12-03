"""DefectDojo *Generic Findings Import* JSON.

One finding per open vulnerability match, per attack chain and per supply-chain
finding.  Only long-standing Generic Findings Import fields are used, so older
DefectDojo releases accept the file too; what has no column of its own (SSVC, KEV,
reachability, threat and chain ids) travels in tags and in the description.

The description holds only facts that stay the same between scans of the same input
(no EPSS, risk score or scan id), because DefectDojo's default de-duplication hashes
it.  Daily-changing numbers go to ``epss_score`` / ``severity_justification``.
"""

from __future__ import annotations

import json
import re
from typing import Any

from startup_sbom.models import (
    AttackChain,
    Report,
    Severity,
    SSVCDecision,
    SupplyChainFinding,
)
from startup_sbom.report.findings import VulnFinding, finding_path, vulnerability_findings
from startup_sbom.report.markdown import md
from startup_sbom.report.native import RenderOptions, canonical, iso_z, timestamp
from startup_sbom.textsafe import safe

TEST_TYPE = "Startup-SBOM"  # DefectDojo shows it as "Startup-SBOM Scan (Generic Findings Import)"
MAX_CHAIN_TAGS = 10
MAX_REFERENCES = 20
_SEVERITY = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.NONE: "Info",
    Severity.UNKNOWN: "Info",
}
_CWE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_TAG = re.compile(r"[^a-z0-9:._*-]+")


def tag(*parts: str) -> str:
    """A DefectDojo tag: lower case, no spaces or commas (DefectDojo splits on those)."""
    return _TAG.sub("-", ":".join(parts).lower()).strip("-")[:100]


def code(text: str, limit: int = 400) -> str:
    """Untrusted text as a Markdown code span (shown literally, copy-paste safe)."""
    return "`" + safe(text, limit).replace("`", "'").replace("|", "%7C") + "`"


def ssvc_tag(decision: SSVCDecision) -> str:
    return tag("ssvc", decision.value.replace("*", "-star"))


class DefectDojoRenderer:
    """Builds the Generic Findings Import document for one report."""

    def __init__(self, report: Report) -> None:
        self.report = canonical(report)
        self.date = iso_z(timestamp(self.report))[:10]

    def document(self) -> dict[str, Any]:
        r = self.report
        findings = [self.vulnerability(f) for f in vulnerability_findings(r)]
        findings += [self.chain(c) for c in r.attack_chains]
        findings += [self.supply_chain(f) for f in r.supply_chain.findings]
        return {
            "name": "Startup-SBOM",
            "type": TEST_TYPE,
            "version": r.metadata.tool_version,
            "description": md(f"Startup-SBOM scan of {r.metadata.target.reference}", 500),
            "static_tool": True,
            "dynamic_tool": False,
            "findings": findings,
        }

    # -- one finding per kind ------------------------------------------------------
    def _base(self, title: str, severity: Severity, description: str) -> dict[str, Any]:
        return {
            "title": safe(title, 500),
            "severity": _SEVERITY[severity],
            "description": description,
            "date": self.date,
            "active": True,
            "verified": False,
            "static_finding": True,
            "dynamic_finding": False,
        }

    def vulnerability(self, f: VulnFinding) -> dict[str, Any]:
        v, t = f.vuln, f.threat
        version = v.installed_version
        rows = [
            ("Package", f"{md(f.package_name)} {md(version)}"),
            ("Package URL", code(f.purl)),
            ("Reachability", md(f.reachability.value.replace("_", " "))),
        ]
        if t is not None:
            rows += [
                ("Attack path", f"{md(t.precondition)} -> {md(t.postcondition)}"),
                ("Services", md(", ".join(t.services) or "-", 400)),
            ]
        rows += [
            ("Threat id", md(f.uid)),
            ("Attack chains", md(", ".join(c.id for c in f.chains) or "-", 600)),
            ("Fixed in", md(", ".join(v.fixed_versions) or "no fixed version known", 300)),
            ("Location", code(f.path)),
        ]
        description = "\n".join(
            [
                f"**{md(v.id)}** in {md(f.package_name)} {md(version)}",
                "",
                md(v.summary or v.id, 2000),
                "",
                "| | |",
                "|---|---|",
                *(f"| {k} | {val} |" for k, val in rows),
            ]
        )
        item = self._base(f"{v.id} in {f.package_name} {version}", f.severity, description)
        item |= {
            "unique_id_from_tool": f.uid,
            "vuln_id_from_tool": v.id,
            "vulnerability_ids": list(dict.fromkeys(i for i in (f.cve, v.id, *v.aliases) if i)),
            "component_name": f.package_name[:200],
            "component_version": version[:100],
            "file_path": f.path[:4000],
            "mitigation": md(self._mitigation(f), 2000),
            "severity_justification": safe(self._justification(f), 2000),
            "tags": self._vuln_tags(f),
        }
        if v.references:
            item["references"] = "\n".join(safe(u, 500) for u in v.references[:MAX_REFERENCES])
        if t is not None:
            item["impact"] = md(t.narrative, 4000)
        cwe = next((int(m.group(1)) for c in v.cwes if (m := _CWE.fullmatch(c.strip()))), None)
        if cwe is not None:
            item["cwe"] = cwe
        cvss = f.best_cvss("3")
        if cvss is not None and cvss.vector.startswith("CVSS:3"):
            item["cvssv3"] = cvss.vector
            item["cvssv3_score"] = cvss.base_score
        if v.epss is not None:
            item["epss_score"] = v.epss
        if v.epss_percentile is not None:
            item["epss_percentile"] = v.epss_percentile
        return item

    def chain(self, c: AttackChain) -> dict[str, Any]:
        steps = [
            f"{i}. {md(s.from_state)} -> {md(s.to_state)}: {md(s.title, 300)}"
            + (f" ({md(s.vulnerability)})" if s.vulnerability else "")
            for i, s in enumerate(c.steps, 1)
        ]
        description = "\n".join(
            [f"**Attack chain {md(c.id)}**", "", md(c.narrative, 2000), "", *steps]
        )
        threats = list(dict.fromkeys(s.threat for s in c.steps if s.threat))
        item = self._base(
            f"Attack chain {c.entry} -> {c.goal}", Severity.from_score(c.score / 10.0), description
        )
        item |= {
            "active": not c.mitigated,
            "unique_id_from_tool": c.id,
            "vuln_id_from_tool": "SSBOM-CHAIN",
            "vulnerability_ids": list(
                dict.fromkeys(s.vulnerability for s in c.steps if s.vulnerability)
            ),
            "impact": md(
                f"score {c.score:.1f}/100, likelihood {c.likelihood:.2f}, impact {c.impact:.2f}",
                200,
            ),
            "severity_justification": safe(
                f"chain score {c.score:.1f}; SSVC {c.ssvc_decision}", 200
            ),
            "tags": [
                "startup-sbom",
                "attack-chain",
                ssvc_tag(c.ssvc_decision),
                tag("chain", c.id),
                *(tag("threat", t) for t in threats[:MAX_CHAIN_TAGS]),
                *(["mitigated"] if c.mitigated else []),
            ],
        }
        return item

    def supply_chain(self, f: SupplyChainFinding) -> dict[str, Any]:
        pkg = self.report.package_by_id().get(f.subject)
        lines = [f"**{md(f.title, 300)}**", "", f"Subject: {md(f.subject, 400)}"]
        if f.detail:
            lines += ["", md(f.detail, 2000)]
        if f.evidence:
            lines += ["", "Evidence: " + md(", ".join(f.evidence[:20]), 1000)]
        item = self._base(f.title, f.severity, "\n".join(lines))
        item |= {
            "unique_id_from_tool": f.id,
            "vuln_id_from_tool": tag("SSBOM-SC", f.kind).upper(),
            "file_path": (
                f.subject if f.subject.startswith("/") else finding_path(self.report, pkg, None)
            )[:4000],
            "tags": ["startup-sbom", "supply-chain", tag("sc", f.kind)],
        }
        if pkg is not None:
            item["component_name"] = pkg.name[:200]
            item["component_version"] = pkg.version[:100]
        return item

    # -- details -------------------------------------------------------------------
    @staticmethod
    def _mitigation(f: VulnFinding) -> str:
        if f.threat is not None and f.threat.remediation:
            return f.threat.remediation
        if f.vuln.fixed_versions:
            return f"Upgrade {f.package_name} to {', '.join(f.vuln.fixed_versions)}."
        return "No fixed version is known; reduce exposure or remove the package."

    @staticmethod
    def _justification(f: VulnFinding) -> str:
        v, t = f.vuln, f.threat
        parts = []
        cvss = f.best_cvss()
        if cvss is not None:
            parts.append(f"CVSS {cvss.version} {cvss.base_score} ({cvss.vector})")
        if t is not None:
            parts.append(f"risk score {t.risk_score:.1f}/100")
        if f.ssvc is not None:
            parts.append(f"SSVC {f.ssvc.value}")
        if v.kev is not None:
            ransomware = "; known ransomware use" if v.kev.ransomware else ""
            parts.append(f"CISA KEV since {v.kev.date_added or 'unknown'}{ransomware}")
        if v.epss is not None:
            pct = f" (percentile {v.epss_percentile:.3f})" if v.epss_percentile is not None else ""
            parts.append(f"EPSS {v.epss:.4f}{pct}")
        parts.append(f"reachability {f.reachability.value}")
        return "; ".join(parts)

    @staticmethod
    def _vuln_tags(f: VulnFinding) -> list[str]:
        tags = ["startup-sbom", "vulnerability", tag("reachability", f.reachability.value)]
        if f.ssvc is not None:
            tags.append(ssvc_tag(f.ssvc))
        if f.vuln.kev is not None:
            tags.append("kev")
            if f.vuln.kev.ransomware:
                tags.append("kev:ransomware")
        if f.exploit_available:
            tags.append("exploit-available")
        tags.append(tag("threat", f.uid))
        tags += [tag("chain", c.id) for c in f.chains[:MAX_CHAIN_TAGS]]
        return list(dict.fromkeys(tags))


def build_defectdojo(report: Report) -> dict[str, Any]:
    """The Generic Findings Import document as a dict."""
    return DefectDojoRenderer(report).document()


def render_defectdojo(report: Report, options: RenderOptions) -> str:
    """Render the Generic Findings Import JSON."""
    del options
    return json.dumps(build_defectdojo(report), indent=2, ensure_ascii=False) + "\n"
