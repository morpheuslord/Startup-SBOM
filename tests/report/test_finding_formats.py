"""DefectDojo Generic Findings Import and OCSF Vulnerability Finding outputs."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from reportdata import HOSTILE, SSHD, SUDO, build_report, validate_schema

from startup_sbom.models import (
    CVSSScore,
    IntelBundle,
    KEVInfo,
    Report,
    Severity,
    TargetInfo,
    Vulnerability,
    VulnStatus,
)
from startup_sbom.report import render
from startup_sbom.report.defectdojo import TEST_TYPE, build_defectdojo, code, tag
from startup_sbom.report.findings import finding_path, vulnerability_findings
from startup_sbom.report.native import canonical
from startup_sbom.report.ocsf import CLASS_UID, OCSF_VERSION, build_ocsf
from startup_sbom.threat.reverse import threat_id_for

OCSF_SCHEMA = f"ocsf-{OCSF_VERSION}-vulnerability_finding.schema.json"

# Fields every DefectDojo release of the last years accepts in a Generic Findings
# Import finding.  Anything else makes DefectDojo reject the whole file.
DOJO_FIELDS = {
    "title", "severity", "description", "date", "cwe", "epss_score", "epss_percentile",
    "cvssv3", "cvssv3_score", "mitigation", "impact", "severity_justification", "references",
    "active", "verified", "file_path", "component_name", "component_version",
    "static_finding", "dynamic_finding", "unique_id_from_tool", "vuln_id_from_tool",
    "tags", "vulnerability_ids",
}  # fmt: skip
DOJO_SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}
DOJO_TAG = re.compile(r"^[a-z0-9:._*-]{1,100}$")


def _dojo(report: Report) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(render(report, "defectdojo"))
    return doc


def _ocsf(report: Report) -> list[dict[str, Any]]:
    text = render(report, "ocsf")
    assert text == "" or text.endswith("\n")
    return [json.loads(line) for line in text.splitlines()]


def _vuln(**kw: Any) -> Vulnerability:
    base: dict[str, Any] = {
        "id": "GHSA-xxxx-yyyy-zzzz",
        "package": "pkg:pypi/requests@2.0.0",
        "package_name": "requests",
        "installed_version": "2.0.0",
    }
    return Vulnerability(**(base | kw))


def _with_vulns(*vulns: Vulnerability) -> Report:
    r = build_report()
    r.vulnerabilities = list(vulns)
    r.threats = []
    r.attack_chains = []
    r.supply_chain.findings = []
    return r


# --------------------------------------------------------------------------- shared view
def test_findings_view_skips_closed_and_uses_threat_ids(report: Report) -> None:
    found = list(vulnerability_findings(canonical(report)))
    ids = [f.vuln.id for f in found]
    assert "CVE-2022-9999" not in ids  # not_affected
    assert len(found) == sum(
        v.status is not VulnStatus.NOT_AFFECTED for v in report.vulnerabilities
    )
    by_id = {f.vuln.id: f for f in found}
    sshd = by_id["CVE-2024-6387"]
    assert sshd.uid == "TH-0001"
    assert [c.id for c in sshd.chains] == ["AC-0002"]
    assert sshd.exploit_available  # KEV listed
    assert sshd.cve == "CVE-2024-6387"
    # no threat: the id follows the threat-id scheme, stable for the same match
    libc = by_id["CVE-2023-0002"]
    assert libc.threat is None
    assert libc.uid == threat_id_for("CVE-2023-0002", libc.vuln.package)
    assert libc.uid.startswith("threat-")


def test_findings_view_exploit_from_intel_and_aliases() -> None:
    r = _with_vulns(_vuln(id="GHSA-1", aliases=["CVE-2025-1"]))
    r.intel = [IntelBundle(cve="CVE-2025-1", exploit_available=True, fetched_at=r.metadata.started)]
    (f,) = vulnerability_findings(canonical(r))
    assert f.exploit_available
    assert f.cve == "CVE-2025-1"
    assert f.package is None
    assert f.package_name == "requests"
    assert f.path == "/"  # no package, no threat: nowhere better to point


def test_finding_path_prefers_threat_binaries(report: Report) -> None:
    r = canonical(report)
    t = next(t for t in r.threats if t.id == "TH-0001")
    assert finding_path(r, r.package_by_id()[SSHD], t) == t.binaries[0]
    assert finding_path(r, None, None) == "/"


def test_best_cvss_prefers_newer_on_equal_scores() -> None:
    v = _vuln(
        cvss=[
            CVSSScore(version="2.0", vector="AV:N/AC:L/Au:N/C:P/I:P/A:P", base_score=7.5),
            CVSSScore(version="3.1", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                      base_score=7.5),
            CVSSScore(version="3.1", vector="CVSS:3.1/AV:L", base_score=None),
        ]
    )  # fmt: skip
    (f,) = vulnerability_findings(canonical(_with_vulns(v)))
    best = f.best_cvss()
    assert best is not None
    assert best.version == "3.1"


# --------------------------------------------------------------------------- DefectDojo
def test_defectdojo_document_shape(report: Report) -> None:
    doc = _dojo(report)
    assert doc["type"] == TEST_TYPE
    assert doc["static_tool"] is True
    assert doc["dynamic_tool"] is False
    findings = doc["findings"]
    assert len(findings) == 5 + len(report.attack_chains) + len(report.supply_chain.findings)
    for f in findings:
        assert set(f) <= DOJO_FIELDS, set(f) - DOJO_FIELDS
        assert {"title", "severity", "description"} <= set(f)
        assert f["severity"] in DOJO_SEVERITIES
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", f["date"])
        assert all(DOJO_TAG.match(t) for t in f["tags"]), f["tags"]
        assert "startup-sbom" in f["tags"]
    uids = [f["unique_id_from_tool"] for f in findings]
    assert len(uids) == len(set(uids))  # DefectDojo drops repeated unique ids


def test_defectdojo_vulnerability_carries_ssvc_kev_epss_chain(report: Report) -> None:
    by_uid = {f["unique_id_from_tool"]: f for f in _dojo(report)["findings"]}
    sshd = by_uid["TH-0001"]
    assert sshd["vuln_id_from_tool"] == "CVE-2024-6387"
    assert sshd["vulnerability_ids"][0] == "CVE-2024-6387"
    assert "DEBIAN-CVE-2024-6387" in sshd["vulnerability_ids"]
    assert {"ssvc:act", "kev", "exploit-available", "threat:th-0001", "chain:ac-0002"} <= set(
        sshd["tags"]
    )
    assert any(t.startswith("reachability:") for t in sshd["tags"])
    assert sshd["epss_score"] == pytest.approx(0.43)
    assert sshd["cwe"] == 364
    assert sshd["cvssv3"].startswith("CVSS:3.1/")  # the 4.0 vector is not a cvssv3
    assert 0 < sshd["cvssv3_score"] <= 10
    assert sshd["component_name"] == "openssh-server"
    assert "SSVC Act" in sshd["severity_justification"]
    assert "CISA KEV" in sshd["severity_justification"]
    assert "AC-0002" in sshd["description"]
    assert sshd["file_path"].startswith("/")
    track_star = by_uid["TH-0004"]
    assert "ssvc:track-star" in track_star["tags"]
    assert "cvssv3" in track_star  # CVSS 3.0 vectors count too


def test_defectdojo_description_is_stable_across_daily_changes(report: Report) -> None:
    before = {f["unique_id_from_tool"]: f for f in _dojo(report)["findings"]}
    changed = report.model_copy(deep=True)
    changed.metadata.scan_id = "another-scan"
    for v in changed.vulnerabilities:
        v.epss = 0.99 if v.epss is not None else None
    for t in changed.threats:
        t.risk_score = 1.0
    after = {f["unique_id_from_tool"]: f for f in _dojo(changed)["findings"]}
    assert before.keys() == after.keys()
    for uid, f in before.items():
        assert after[uid]["title"] == f["title"]
        assert after[uid]["description"] == f["description"], uid
    assert after["TH-0001"]["epss_score"] == 0.99
    assert after["TH-0001"]["severity_justification"] != before["TH-0001"]["severity_justification"]


def test_defectdojo_chain_and_supply_chain_findings(report: Report) -> None:
    by_uid = {f["unique_id_from_tool"]: f for f in _dojo(report)["findings"]}
    chain = by_uid["AC-0002"]
    assert chain["vuln_id_from_tool"] == "SSBOM-CHAIN"
    assert {"attack-chain", "chain:ac-0002", "threat:th-0001"} <= set(chain["tags"])
    assert chain["active"] is True
    assert "CVE-2024-6387" in chain["vulnerability_ids"]
    sc = by_uid["SC-0002"]
    assert sc["file_path"] == "/usr/local/bin/agent"
    assert "sc:unmanaged_binary" in sc["tags"]
    assert sc["vuln_id_from_tool"] == "SSBOM-SC:UNMANAGED_BINARY"
    pkg_sc = by_uid["SC-0001"]
    assert pkg_sc["component_name"] == "liblzma5"


def test_defectdojo_mitigated_chain_is_inactive(report: Report) -> None:
    report.attack_chains[0].mitigated = True
    chain = next(
        f
        for f in _dojo(report)["findings"]
        if f["unique_id_from_tool"] == report.attack_chains[0].id
    )
    assert chain["active"] is False
    assert "mitigated" in chain["tags"]


def test_defectdojo_hostile_strings_are_neutralised(hostile_report: Report) -> None:
    doc = _dojo(hostile_report)
    assert "<script>" not in doc["description"]
    # Markdown-rendered fields are escaped; titles are plain text (one clean line).
    markdown = ("description", "mitigation", "impact", "severity_justification")
    for f in doc["findings"]:
        assert "\n" not in f["title"]
        assert "\x1b" not in f["title"]
        assert all(DOJO_TAG.match(t) for t in f["tags"])
        for field in markdown:
            assert "<script>" not in f.get(field, ""), field
            assert "<b>" not in f.get(field, ""), field
    assert HOSTILE not in json.dumps(doc)


@pytest.mark.parametrize(
    ("cwes", "expected"),
    [
        (["CWE-79"], 79),
        (["cwe-22"], 22),
        (["NVD-CWE-Other"], None),
        (["CWE-abc"], None),
        ([], None),
    ],
)
def test_defectdojo_cwe_parsing(cwes: list[str], expected: int | None) -> None:
    (f,) = build_defectdojo(_with_vulns(_vuln(cwes=cwes)))["findings"]
    assert f.get("cwe") == expected


def test_defectdojo_cvss_v2_or_v4_only_has_no_cvssv3() -> None:
    v = _vuln(
        cvss=[
            CVSSScore(version="2.0", vector="AV:N/AC:L/Au:N/C:P/I:P/A:P", base_score=7.5),
            CVSSScore(version="4.0", vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/"
                      "SC:N/SI:N/SA:N", base_score=9.3),
        ]
    )  # fmt: skip
    (f,) = build_defectdojo(_with_vulns(v))["findings"]
    assert "cvssv3" not in f
    assert "cvssv3_score" not in f
    assert "CVSS 4.0 9.3" in f["severity_justification"]


def test_defectdojo_unknown_package_and_absurd_sizes() -> None:
    v = _vuln(
        package="pkg:generic/" + "x" * 5000, package_name="n" * 5000, installed_version="9" * 500
    )
    (f,) = build_defectdojo(_with_vulns(v))["findings"]
    assert f["unique_id_from_tool"] == threat_id_for(v.id, v.package)
    assert len(f["title"]) <= 500
    assert len(f["component_name"]) <= 200
    assert len(f["component_version"]) <= 100
    assert f["severity"] == "Info"  # unknown severity, no score
    assert "references" not in f  # empty lists are left out


def test_defectdojo_empty_report() -> None:
    empty = Report(metadata=build_report().metadata)
    assert _dojo(empty)["findings"] == []


def test_tag_and_code_helpers() -> None:
    assert tag("Reachability", "Network Service, x") == "reachability:network-service-x"
    assert tag("a" * 300).startswith("a")
    assert len(tag("a" * 300)) == 100
    assert tag("--x--") == "x"
    assert code("a`b|c\nd") == "`a'b%7Cc d`"


# --------------------------------------------------------------------------- OCSF
@pytest.mark.parametrize("variant", ["plain", "hostile", "container"])
def test_ocsf_events_validate_against_the_official_schema(variant: str) -> None:
    report = build_report(hostile=variant == "hostile", container=variant == "container")
    events = _ocsf(report)
    assert len(events) == 5
    for e in events:
        validate_schema(e, OCSF_SCHEMA)


def test_ocsf_event_fields(report: Report) -> None:
    events = {e["finding_info"]["uid"]: e for e in _ocsf(report)}
    e = events["TH-0001"]
    assert e["class_uid"] == CLASS_UID == 2002
    assert e["category_uid"] == 2
    assert e["type_uid"] == 200201
    assert e["metadata"]["version"] == OCSF_VERSION
    assert e["metadata"]["product"]["name"] == "startup-sbom"
    assert e["metadata"]["correlation_uid"] == report.metadata.scan_id
    assert e["severity_id"] == 4
    assert e["severity"] == "High"
    assert e["risk_score"] == 92  # rounded threat risk score
    (vuln,) = e["vulnerabilities"]
    assert vuln["cve"]["uid"] == "CVE-2024-6387"
    assert vuln["cve"]["epss"]["score"] == "0.43000"
    assert {c["version"] for c in vuln["cve"]["cvss"]} == {"3.1", "4.0"}
    assert vuln["cve"]["related_cwes"] == [{"uid": "CWE-364"}]
    assert "advisory" not in vuln
    assert "cwe" not in vuln
    assert vuln["is_exploit_available"] is True
    assert vuln["related_vulnerabilities"] == ["DEBIAN-CVE-2024-6387"]
    (pkg,) = vuln["affected_packages"]
    assert pkg["purl"] == SSHD
    assert pkg["type"] == "Operating System"
    tags = {(t["name"], t["value"]) for t in e["finding_info"]["tags"]}
    assert {("ssvc", "Act"), ("chain", "AC-0002"), ("threat", "TH-0001")} <= tags
    assert any(name == "kev" for name, _ in tags)
    assert e["resources"][0]["type"] == "Root Filesystem"  # dir: target


def test_ocsf_without_cve_uses_advisory_and_still_validates() -> None:
    v = _vuln(
        cwes=["CWE-20", "CWE-400"],
        kev=KEVInfo(date_added="2025-01-02", ransomware=True),
        severity=Severity.CRITICAL,
        references=["https://example.org/a"],
        fixed_versions=["2.1.0"],
    )
    (e,) = _ocsf(_with_vulns(v))
    validate_schema(e, OCSF_SCHEMA)
    (vuln,) = e["vulnerabilities"]
    assert vuln["advisory"]["uid"] == "GHSA-xxxx-yyyy-zzzz"
    assert vuln["advisory"]["related_cwes"] == [{"uid": "CWE-20"}, {"uid": "CWE-400"}]
    assert "cve" not in vuln
    assert vuln["is_fix_available"] is True
    assert vuln["affected_packages"][0]["fixed_in_version"] == "2.1.0"
    assert "type_id" not in vuln["affected_packages"][0]  # no package record to classify
    tags = {(t["name"], t["value"]) for t in e["finding_info"]["tags"]}
    assert ("kev", "2025-01-02") in tags
    assert ("kev_ransomware", "true") in tags
    assert "risk_score" not in e  # no threat, no risk score
    assert e["severity_id"] == 5


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("host", "Host"),
        ("container", "Container"),
        ("docker-archive", "Container Image"),
        ("oci-archive", "Container Image"),
        ("tar", "Root Filesystem"),
        ("something-new", "Root Filesystem"),
    ],
)
def test_ocsf_resource_type(report: Report, kind: str, expected: str) -> None:
    report.metadata.target = TargetInfo(kind=kind, reference="ref", digest="sha256:" + "a" * 64)
    e = _ocsf(report)[0]
    assert e["resources"][0] == {
        "uid": "sha256:" + "a" * 64,
        "name": "ref",
        "type": expected,
        "labels": e["resources"][0]["labels"],
    }
    validate_schema(e, OCSF_SCHEMA)


def test_ocsf_is_json_lines_and_deterministic(report: Report, hostile_report: Report) -> None:
    for r in (report, hostile_report):
        text = render(r, "ocsf")
        assert text == render(r, "ocsf")
        lines = text.split("\n")
        assert lines[-1] == ""
        assert all(line.startswith("{") and line.endswith("}") for line in lines[:-1])
    for e in _ocsf(hostile_report):
        assert "\n" not in e["message"]
        assert "\n" not in e["finding_info"]["title"]
        assert all("\x1b" not in t["value"] for t in e["finding_info"]["tags"])


def test_ocsf_empty_and_closed_only_reports() -> None:
    assert render(Report(metadata=build_report().metadata), "ocsf") == ""
    closed = _with_vulns(
        _vuln(status=VulnStatus.FIXED), _vuln(id="X", status=VulnStatus.NOT_AFFECTED)
    )
    assert render(closed, "ocsf") == ""
    assert build_ocsf(closed) == []


def test_ocsf_unscored_cvss_and_bad_dates_are_skipped() -> None:
    v = _vuln(
        id="CVE-2025-0001",
        cvss=[CVSSScore(version="3.1", vector="CVSS:3.1/AV:N", base_score=None)],
        published="not a date",
        modified="2025-02-03T04:05:06Z",
        epss=0.5,
    )
    (e,) = _ocsf(_with_vulns(v))
    validate_schema(e, OCSF_SCHEMA)
    cve = e["vulnerabilities"][0]["cve"]
    assert "cvss" not in cve
    assert "created_time" not in cve
    assert cve["modified_time"] == 1738555506000
    assert cve["epss"] == {"score": "0.50000"}


def test_sudo_fixture_is_present(report: Report) -> None:
    # guards the fixture assumptions the tests above rely on
    assert any(v.package == SUDO for v in report.vulnerabilities)
