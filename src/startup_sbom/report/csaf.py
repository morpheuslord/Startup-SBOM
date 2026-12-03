"""CSAF 2.0 VEX document (profile ``csaf_vex``).

The statuses come from :func:`startup_sbom.report.openvex.assessments`, so this
document says exactly what the OpenVEX and CycloneDX VEX outputs say: installed-only
vulnerabilities are ``under_investigation`` unless the operator opted in, and KEV-listed
ones are never ``not_affected`` by reachability alone.

The product tree holds one full product name per installed package (purl as the
identification helper).  Every ``known_not_affected`` product carries a flag or an
impact statement and every ``known_affected`` product a remediation, as the profile
requires.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

from startup_sbom.models import Report, Vulnerability, VulnStatus
from startup_sbom.report.native import (
    PROJECT_URL,
    RenderOptions,
    iso_z,
    scan_uuid,
    short_hash,
    timestamp,
)
from startup_sbom.report.openvex import VexStatus, VexVerdict, assessments
from startup_sbom.vulns.normalize import is_cve

#: VEX status -> CSAF product status list.
PRODUCT_STATUS = {
    VexStatus.FIXED: "fixed",
    VexStatus.AFFECTED: "known_affected",
    VexStatus.NOT_AFFECTED: "known_not_affected",
    VexStatus.UNDER_INVESTIGATION: "under_investigation",
}
_SEVERITY = ((9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW"), (0.0, "NONE"))


def product_id(package: str) -> str:
    """Stable CSAF product id of a package."""
    return f"CSAFPID-{short_hash(package, length=12)}"


def _product_tree(report: Report, packages: set[str]) -> dict[str, Any]:
    by_id = report.package_by_id()
    names: list[dict[str, Any]] = []
    for pid in sorted(packages):
        pkg = by_id.get(pid)
        entry: dict[str, Any] = {
            "name": f"{pkg.name} {pkg.version}" if pkg else pid,
            "product_id": product_id(pid),
        }
        purl = (pkg.purl if pkg else None) or (pid if pid.startswith("pkg:") else None)
        if purl and "/" in purl:  # the CSAF purl pattern needs pkg:type/name
            entry["product_identification_helper"] = {"purl": purl}
        names.append(entry)
    return {"full_product_names": names}


def _ids(v: Vulnerability, cve: str | None) -> list[dict[str, str]]:
    others = sorted({v.id, *v.aliases} - {cve} - {""})
    return [{"system_name": o.split("-", 1)[0] or "id", "text": o} for o in others]


def _remediation(v: Vulnerability, verdict: VexVerdict) -> str:
    if verdict.upstream:
        return "vendor_fix" if v.fixed_versions else "none_available"
    if v.fixed_versions:
        return "vendor_fix"
    return "no_fix_planned" if v.status is VulnStatus.WILL_NOT_FIX else "none_available"


def _cvss(v: Vulnerability, pids: list[str]) -> list[dict[str, Any]]:
    best = next(
        (c for c in v.cvss if c.version in ("3.1", "3.0") and c.base_score is not None), None
    )
    if best is None or best.base_score is None:
        return []
    severity = next(label for floor, label in _SEVERITY if best.base_score >= floor)
    return [
        {
            "cvss_v3": {
                "version": best.version,
                "vectorString": best.vector,
                "baseScore": best.base_score,
                "baseSeverity": severity,
            },
            "products": pids,
        }
    ]


def _vulnerability(vid: str, rows: list[tuple[Vulnerability, VexVerdict]]) -> dict[str, Any]:
    status: dict[str, list[str]] = defaultdict(list)
    flags: dict[str, list[str]] = defaultdict(list)
    threats: list[dict[str, Any]] = []
    remediations: list[dict[str, Any]] = []
    for v, verdict in rows:
        pid = product_id(v.package)
        status[PRODUCT_STATUS[verdict.status]].append(pid)
        if verdict.status is VexStatus.NOT_AFFECTED:
            if verdict.justification:
                flags[verdict.justification].append(pid)
            threats.append(
                {
                    "category": "impact",
                    "details": verdict.note or "Not affected.",
                    "product_ids": [pid],
                }
            )
        elif verdict.status is VexStatus.AFFECTED:
            remediations.append(
                {
                    "category": _remediation(v, verdict),
                    "details": verdict.action or verdict.note or "No remediation is known.",
                    "product_ids": [pid],
                }
            )
        elif verdict.note:
            threats.append({"category": "impact", "details": verdict.note, "product_ids": [pid]})
    first = rows[0][0]
    cve = vid if is_cve(vid) else next((a for a in sorted(first.aliases) if is_cve(a)), None)
    out: dict[str, Any] = {}
    if cve:
        out["cve"] = cve
    ids = _ids(first, cve)
    if ids:
        out["ids"] = ids
    out["notes"] = [
        {
            "category": "description",
            "text": first.summary or f"{vid} matched against installed packages.",
            "title": "Vulnerability description",
        }
    ]
    out["product_status"] = {k: sorted(set(p)) for k, p in sorted(status.items())}
    if flags:
        out["flags"] = [{"label": k, "product_ids": sorted(p)} for k, p in sorted(flags.items())]
    if remediations:
        out["remediations"] = remediations
    scores = _cvss(first, sorted({product_id(v.package) for v, _ in rows}))
    if scores:
        out["scores"] = scores
    if threats:
        out["threats"] = threats
    return out


def build_csaf_vex(report: Report, options: RenderOptions) -> dict[str, Any]:
    """Build the CSAF 2.0 VEX document as a dict."""
    grouped: dict[str, list[tuple[Vulnerability, VexVerdict]]] = defaultdict(list)
    for v, verdict in assessments(report, options):
        grouped[v.id].append((v, verdict))
    when = iso_z(timestamp(report))
    target = report.metadata.target.reference
    version = report.metadata.tool_version
    doc: dict[str, Any] = {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "lang": "en",
            "publisher": {
                "category": "other",
                "name": "startup-sbom",
                "namespace": PROJECT_URL,
            },
            "title": f"startup-sbom VEX for {target}" if target else "startup-sbom VEX",
            "tracking": {
                "current_release_date": when,
                "generator": {"date": when, "engine": {"name": "startup-sbom", "version": version}},
                "id": f"startup-sbom-{scan_uuid(report, 'csaf-vex')}",
                "initial_release_date": when,
                "revision_history": [{"date": when, "number": "1", "summary": "Initial version"}],
                "status": "final",
                "version": "1",
            },
        },
    }
    if not grouped:
        # the schema needs one product and allows no empty vulnerability list
        system = report.os.pretty_name or report.os.id or target or "analysed system"
        doc["product_tree"] = {
            "full_product_names": [{"name": system, "product_id": product_id("system")}]
        }
        doc["document"]["notes"] = [
            {
                "category": "summary",
                "text": "No vulnerabilities were matched against the installed packages.",
                "title": "Summary",
            }
        ]
        return doc
    doc["product_tree"] = _product_tree(report, {v.package for v in report.vulnerabilities})
    doc["vulnerabilities"] = [_vulnerability(vid, rows) for vid, rows in sorted(grouped.items())]
    return doc


def render_csaf_vex(report: Report, options: RenderOptions) -> str:
    """Render the CSAF 2.0 VEX document."""
    return json.dumps(build_csaf_vex(report, options), indent=2, ensure_ascii=False) + "\n"
