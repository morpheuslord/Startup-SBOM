"""OCSF Vulnerability Finding events (class 2002) as JSON Lines, for SIEM pipelines.

One event per open vulnerability match, pinned to OCSF :data:`OCSF_VERSION` and
validated against that version's official schema in the tests.  Fields OCSF has no
place for (SSVC decision, KEV listing, reachability, attack-chain ids) go into
``finding_info.tags`` as name/value pairs.  ``finding_info.uid`` is the threat id,
stable across scans of the same input, so a SIEM can follow one finding over time.
"""

from __future__ import annotations

import json
from typing import Any

from startup_sbom.models import (
    Confidence,
    CVSSScore,
    Report,
    Severity,
)
from startup_sbom.report.findings import VulnFinding, vulnerability_findings
from startup_sbom.report.native import (
    PROJECT_URL,
    RenderOptions,
    canonical,
    parse_time,
    short_hash,
    timestamp,
)
from startup_sbom.textsafe import safe, safe_block

OCSF_VERSION = "1.10.0"
VENDOR = "morpheuslord"
CLASS_UID = 2002  # Vulnerability Finding
CATEGORY_UID = 2  # Findings
ACTIVITY_CREATE = 1
STATUS_NEW = 1
MAX_REFERENCES = 50
MAX_CHAIN_TAGS = 20

_SEVERITY_ID = {
    Severity.UNKNOWN: (0, "Unknown"),
    Severity.NONE: (1, "Informational"),
    Severity.LOW: (2, "Low"),
    Severity.MEDIUM: (3, "Medium"),
    Severity.HIGH: (4, "High"),
    Severity.CRITICAL: (5, "Critical"),
}
_CONFIDENCE_ID = {
    Confidence.LOW: (1, "Low"),
    Confidence.MEDIUM: (2, "Medium"),
    Confidence.HIGH: (3, "High"),
}
# What kind of resource each target kind is, in OCSF resource_details.type words.
_RESOURCE_TYPE = {
    "host": "Host",
    "container": "Container",
    "docker-archive": "Container Image",
    "oci-dir": "Container Image",
    "oci-archive": "Container Image",
}


def _ms(seconds: float) -> int:
    """OCSF timestamps are integer milliseconds since the epoch."""
    return int(seconds * 1000)


class OcsfRenderer:
    """Builds the OCSF events of one report."""

    def __init__(self, report: Report) -> None:
        self.report = canonical(report)
        self.time = _ms(timestamp(self.report).timestamp())
        md = self.report.metadata
        self.product = {
            "name": "startup-sbom",
            "vendor_name": VENDOR,
            "version": md.tool_version,
            "url_string": PROJECT_URL,
        }
        self.resources = [self._resource()]

    def events(self) -> list[dict[str, Any]]:
        return [self.event(f) for f in vulnerability_findings(self.report)]

    def event(self, f: VulnFinding) -> dict[str, Any]:
        v, t = f.vuln, f.threat
        sev_id, sev_name = _SEVERITY_ID[f.severity]
        conf_id, conf_name = _CONFIDENCE_ID[t.confidence if t else v.match_confidence]
        title = f"{v.id} in {f.package_name} {v.installed_version}"
        event: dict[str, Any] = {
            "activity_id": ACTIVITY_CREATE,
            "activity_name": "Create",
            "category_uid": CATEGORY_UID,
            "category_name": "Findings",
            "class_uid": CLASS_UID,
            "class_name": "Vulnerability Finding",
            "type_uid": CLASS_UID * 100 + ACTIVITY_CREATE,
            "type_name": "Vulnerability Finding: Create",
            "severity_id": sev_id,
            "severity": sev_name,
            "status_id": STATUS_NEW,
            "status": "New",
            "confidence_id": conf_id,
            "confidence": conf_name,
            "time": self.time,
            "message": safe(title, 500),
            "metadata": {
                "version": OCSF_VERSION,
                "product": self.product,
                "uid": short_hash(self.report.metadata.scan_id, f.uid, length=32),
                "correlation_uid": self.report.metadata.scan_id,
            },
            "finding_info": {
                "uid": f.uid,
                "title": safe(title, 500),
                "desc": safe_block(t.narrative if t else (v.summary or v.id), 4000),
                "types": ["Vulnerability"],
                "created_time": self.time,
                "tags": self._tags(f),
            },
            "vulnerabilities": [self._vulnerability(f)],
            "resources": self.resources,
        }
        if t is not None:
            event["risk_score"] = round(t.risk_score)
        return event

    # -- objects -------------------------------------------------------------------
    def _resource(self) -> dict[str, Any]:
        target = self.report.metadata.target
        container = self.report.container
        res: dict[str, Any] = {
            "uid": target.digest or target.reference,
            "name": safe(target.reference, 500),
            "type": _RESOURCE_TYPE.get(target.kind, "Root Filesystem"),
        }
        labels = [f"target:{target.kind}"]
        if target.platform:
            labels.append(f"platform:{target.platform}")
        if self.report.os.pretty_name:
            labels.append(f"os:{self.report.os.pretty_name}")
        if container is not None and container.image:
            labels.append(f"image:{container.image}")
        res["labels"] = [safe(x, 300) for x in labels]
        return res

    def _vulnerability(self, f: VulnFinding) -> dict[str, Any]:
        v = f.vuln
        sev_name = _SEVERITY_ID[f.severity][1]
        out: dict[str, Any] = {
            "title": safe(v.summary or v.id, 500),
            "desc": safe_block(v.summary or v.id, 4000),
            "severity": sev_name,
            "is_fix_available": bool(v.fixed_versions),
            "affected_packages": [self._package(f)],
            "references": [safe(u, 1000) for u in v.references[:MAX_REFERENCES]],
        }
        # OCSF allows just one of cve / advisory / cwe: the CVE when there is one, else
        # the advisory id.  CWEs ride along inside that object as related_cwes.
        cwes = [{"uid": safe(c, 50)} for c in v.cwes]
        cve = f.cve
        if cve is not None:
            out["cve"] = self._cve(f, cve)
        else:
            out["advisory"] = {"uid": safe(v.id, 200), "title": safe(v.summary or v.id, 500)}
            if cwes:
                out["advisory"]["related_cwes"] = cwes
        related = [a for a in (v.id, *v.aliases, *v.advisories) if a != cve]
        if related:
            out["related_vulnerabilities"] = [safe(a, 200) for a in dict.fromkeys(related)]
        if f.exploit_available:
            out["is_exploit_available"] = True
        if v.kev is not None:
            out["exploit_type"] = "Known exploited (CISA KEV)"
        remedy = f.threat.remediation if f.threat else None
        if remedy:
            out["remediation"] = {"desc": safe_block(remedy, 2000)}
        return out

    def _cve(self, f: VulnFinding, cve: str) -> dict[str, Any]:
        v = f.vuln
        out: dict[str, Any] = {"uid": cve, "title": safe(v.summary or cve, 500)}
        cvss = [self._cvss(c) for c in v.cvss if c.base_score is not None]
        if cvss:
            out["cvss"] = cvss
        if v.epss is not None:
            epss: dict[str, Any] = {"score": f"{v.epss:.5f}"}
            if v.epss_percentile is not None:
                epss["percentile"] = v.epss_percentile
            out["epss"] = epss
        for key, value in (("created_time", v.published), ("modified_time", v.modified)):
            when = parse_time(value)
            if when is not None:
                out[key] = _ms(when.timestamp())
        if v.cwes:
            out["related_cwes"] = [{"uid": safe(c, 50)} for c in v.cwes]
        return out

    @staticmethod
    def _cvss(c: CVSSScore) -> dict[str, Any]:
        out: dict[str, Any] = {
            "version": c.version,
            "base_score": c.base_score,
            "depth": "Base",
            "vector_string": safe(c.vector, 300),
        }
        if c.severity is not Severity.UNKNOWN:
            out["severity"] = _SEVERITY_ID[c.severity][1]
        if c.source:
            out["vendor_name"] = safe(c.source, 100)
        return out

    def _package(self, f: VulnFinding) -> dict[str, Any]:
        pkg = f.package
        out: dict[str, Any] = {
            "name": safe(f.package_name, 300),
            "version": safe(f.vuln.installed_version, 200),
            "purl": safe(f.purl, 1000),
            "path": safe(f.path, 1000),
        }
        if f.vuln.fixed_versions:
            out["fixed_in_version"] = safe(f.vuln.fixed_versions[0], 200)
        if pkg is not None:
            out["package_manager"] = pkg.type.value
            out["type_id"] = 2 if pkg.type.value in {"deb", "rpm", "apk", "alpm"} else 1
            out["type"] = "Operating System" if out["type_id"] == 2 else "Application"
            if pkg.arch:
                out["architecture"] = safe(pkg.arch, 50)
            if pkg.epoch is not None:
                out["epoch"] = pkg.epoch
            if pkg.license:
                out["license"] = safe(pkg.license, 300)
            if pkg.vendor:
                out["vendor_name"] = safe(pkg.vendor, 200)
        return out

    @staticmethod
    def _tags(f: VulnFinding) -> list[dict[str, str]]:
        tags = [("reachability", f.reachability.value), ("threat", f.uid)]
        if f.ssvc is not None:
            tags.append(("ssvc", f.ssvc.value))
        if f.vuln.kev is not None:
            tags.append(("kev", f.vuln.kev.date_added or "true"))
            if f.vuln.kev.ransomware:
                tags.append(("kev_ransomware", "true"))
        if f.threat is not None:
            tags += [("precondition", f.threat.precondition)]
            tags += [("postcondition", f.threat.postcondition)]
        tags += [("chain", c.id) for c in f.chains[:MAX_CHAIN_TAGS]]
        return [{"name": k, "value": safe(val, 300)} for k, val in tags]


def build_ocsf(report: Report) -> list[dict[str, Any]]:
    """The OCSF events of ``report`` as dicts."""
    return OcsfRenderer(report).events()


def render_ocsf(report: Report, options: RenderOptions) -> str:
    """Render JSON Lines: one compact OCSF event per line."""
    del options
    return "".join(
        json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n" for e in build_ocsf(report)
    )
