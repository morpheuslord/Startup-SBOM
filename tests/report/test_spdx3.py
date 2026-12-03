"""SPDX 3.0.1 JSON-LD output: official validation, inventory, Security profile, honesty."""

from __future__ import annotations

import json
from typing import Any

import pytest
import spdx_python_model
from reportdata import (
    HOSTILE,
    LIBC32,
    LIBSSL,
    LZMA,
    NGINX,
    SSHD,
    SUDO,
    build_report,
    validate_spdx3,
)

from startup_sbom.models import CVSSScore, KEVInfo, Package, PackageType, Report, Vulnerability
from startup_sbom.report import RenderOptions, render
from startup_sbom.report.spdx3 import SPDX3_CONTEXT, build_spdx3, sbom_type

OPT_IN = RenderOptions(vex_not_affected_unreachable=True)


def _doc(report: Report, options: RenderOptions | None = None) -> dict[str, Any]:
    return json.loads(render(report, "spdx3", options))


def _of(doc: dict[str, Any], type_: str) -> list[dict[str, Any]]:
    return [e for e in doc["@graph"] if e["type"] == type_]


def _by_id(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {e["spdxId"]: e for e in doc["@graph"] if "spdxId" in e}


def _vex(doc: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    """VEX assessments keyed by (vulnerability name, package purl)."""
    ids = _by_id(doc)
    out = {}
    for e in doc["@graph"]:
        if e["type"].startswith("security_Vex"):
            assert len(e["to"]) == 1
            key = (ids[e["from"]]["name"], ids[e["to"][0]].get("software_packageUrl"))
            assert key not in out, f"two VEX statements for {key}"
            out[key] = e
    return out


# --------------------------------------------------------------------------- validity
@pytest.mark.parametrize(
    ("variant", "options"),
    [
        ({}, None),
        ({"hostile": True}, None),
        ({"container": True}, None),
        ({}, OPT_IN),
    ],
    ids=["plain", "hostile", "container", "vex-opt-in"],
)
def test_validates_with_official_spdx3_tooling(
    variant: dict[str, bool], options: RenderOptions | None
) -> None:
    doc = _doc(build_report(**variant), options)
    validate_spdx3(doc)  # JSON Schema + SHACL (spdx3-validate engine)
    model, objects = spdx_python_model.load_data(doc)  # official bindings round-trip
    assert model.__name__.endswith("v3_0_1")
    assert len(objects.objects) == len(doc["@graph"])


def test_empty_report_validates() -> None:
    doc = _doc(Report(metadata=build_report().metadata))
    validate_spdx3(doc)
    assert not _of(doc, "security_Vulnerability")
    sbom = _of(doc, "software_Sbom")[0]
    assert len(sbom["rootElement"]) == 1


def test_validator_rejects_broken_documents(report: Report) -> None:
    """The validation helper really catches violations (it is not a no-op)."""
    doc = build_spdx3(report, RenderOptions())
    affected = _of(doc, "security_VexAffectedVulnAssessmentRelationship")[0]
    del affected["security_actionStatement"]  # mandatory in the Security profile
    with pytest.raises(AssertionError, match="VexAffectedVulnAssessmentRelationship"):
        validate_spdx3(doc)
    # passes the JSON Schema, but SHACL sees a reference to an element that does not exist
    doc = build_spdx3(report, RenderOptions())
    _of(doc, "Relationship")[0]["to"] = ["https://example.invalid/doc#SPDXRef-missing"]
    with pytest.raises(AssertionError, match="ClassConstraintComponent"):
        validate_spdx3(doc)
    doc = build_spdx3(report, RenderOptions())
    _of(doc, "software_Package")[0]["software_primaryPurpose"] = "spaceship"
    with pytest.raises(AssertionError):
        validate_spdx3(doc)
    with pytest.raises(AssertionError):
        validate_spdx3({**doc, "@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld"})


# --------------------------------------------------------------------------- document
def test_document_skeleton(report: Report) -> None:
    doc = _doc(report)
    assert doc["@context"] == SPDX3_CONTEXT
    creation = doc["@graph"][0]
    assert creation == {
        "type": "CreationInfo",
        "@id": "_:creationinfo",
        "specVersion": "3.0.1",
        "created": "2026-10-10T12:00:00Z",
        "createdBy": creation["createdBy"],
        "createdUsing": creation["createdUsing"],
    }
    ids = _by_id(doc)
    assert ids[creation["createdBy"][0]] == {
        "type": "SoftwareAgent",
        "spdxId": creation["createdBy"][0],
        "creationInfo": "_:creationinfo",
        "name": "startup-sbom",
    }
    assert ids[creation["createdUsing"][0]]["name"] == "startup-sbom-2.0.0"
    spdx_doc = _of(doc, "SpdxDocument")[0]
    sbom = _of(doc, "software_Sbom")[0]
    assert spdx_doc["rootElement"] == [sbom["spdxId"]]
    assert spdx_doc["profileConformance"] == ["core", "software", "simpleLicensing", "security"]
    assert ids[spdx_doc["dataLicense"]]["simplelicensing_licenseExpression"] == "CC0-1.0"
    assert sbom["software_sbomType"] == ["analyzed"]
    assert "Socket activation not fully modelled" in sbom["comment"]
    # every element is listed in the SBOM, every reference resolves, ids are unique
    spdx_ids = [e["spdxId"] for e in doc["@graph"] if "spdxId" in e]
    assert len(spdx_ids) == len(set(spdx_ids))
    document_only = {sbom["spdxId"], spdx_doc["spdxId"], spdx_doc["dataLicense"]}
    assert set(sbom["element"]) == set(spdx_ids) - document_only
    assert set(spdx_doc["element"]) == set(spdx_ids) - {spdx_doc["spdxId"], spdx_doc["dataLicense"]}
    for e in doc["@graph"]:
        for ref in ([e["from"]] if "from" in e else []) + e.get("to", []):
            assert ref in ids


def test_os_root_and_inventory(report: Report) -> None:
    doc = _doc(report)
    ids = _by_id(doc)
    root = ids[_of(doc, "software_Sbom")[0]["rootElement"][0]]
    assert root["software_primaryPurpose"] == "operatingSystem"
    assert (root["name"], root["software_packageVersion"]) == ("debian", "12")
    assert ids[root["suppliedBy"]]["name"] == "Debian Project"
    pkgs = [p for p in _of(doc, "software_Package") if p["software_primaryPurpose"] == "library"]
    assert len(pkgs) == len(report.packages)
    contains = [r for r in _of(doc, "Relationship") if r["relationshipType"] == "contains"]
    assert len(contains) == 1
    assert contains[0]["from"] == root["spdxId"]
    assert set(contains[0]["to"]) == {p["spdxId"] for p in pkgs}
    # static analysis cannot prove an inventory or dependency list complete: say so
    edges = [
        r for r in _of(doc, "Relationship") if r["relationshipType"] in ("contains", "dependsOn")
    ]
    assert {r["completeness"] for r in edges} == {"noAssertion"}
    describes = [r for r in _of(doc, "Relationship") if r["relationshipType"] == "describes"]
    assert [(r["from"], r["to"]) for r in describes] == [
        (_of(doc, "software_Sbom")[0]["spdxId"], [root["spdxId"]])
    ]
    sudo = next(p for p in pkgs if p["software_packageUrl"] == SUDO)
    assert sudo["externalIdentifier"] == [
        {
            "type": "ExternalIdentifier",
            "externalIdentifierType": "cpe23",
            "identifier": "cpe:2.3:a:sudo_project:sudo:1.9.13p3:*:*:*:*:*:*:*",
        }
    ]
    sshd = next(p for p in pkgs if p["software_packageUrl"] == SSHD)
    assert sshd["software_homePage"] == "https://www.openssh.com/"
    assert sshd["software_sourceInfo"] == "built from source package openssh 1:9.2p1-2+deb12u3"
    assert sshd["comment"] == "arch: amd64"


def test_container_root_carries_image_digest(container_report: Report) -> None:
    doc = _doc(container_report)
    ids = _by_id(doc)
    root = ids[_of(doc, "software_Sbom")[0]["rootElement"][0]]
    assert root["software_primaryPurpose"] == "container"
    assert root["verifiedUsing"] == [
        {
            "type": "Hash",
            "algorithm": "sha256",
            "hashValue": "a" * 64,
            "comment": "OCI image digest",
        }
    ]
    edge = next(r for r in _of(doc, "Relationship") if r["from"] == root["spdxId"])
    assert edge["relationshipType"] == "contains"
    assert ids[edge["to"][0]]["software_primaryPurpose"] == "operatingSystem"


def test_dependencies_match_spdx23(report: Report) -> None:
    """Both SPDX renderers share the inventory, so their dependency graphs agree."""
    doc3 = _doc(report)
    ids = _by_id(doc3)
    edges3 = {
        (ids[r["from"]]["software_packageUrl"], ids[t]["software_packageUrl"])
        for r in _of(doc3, "Relationship")
        if r["relationshipType"] == "dependsOn"
        for t in r["to"]
    }
    doc2 = json.loads(render(report, "spdx"))
    purl2 = {
        p["SPDXID"]: p["externalRefs"][0]["referenceLocator"]
        for p in doc2["packages"]
        if p.get("externalRefs")
    }
    edges2 = {
        (purl2[r["spdxElementId"]], purl2[r["relatedSpdxElement"]])
        for r in doc2["relationships"]
        if r["relationshipType"] == "DEPENDS_ON"
    }
    assert edges3 == edges2
    assert (SSHD, LIBSSL) in edges3


def test_licenses(report: Report) -> None:
    doc = _doc(report)
    ids = _by_id(doc)
    declared = {
        ids[r["from"]]["software_packageUrl"]: ids[r["to"][0]]
        for r in _of(doc, "Relationship")
        if r["relationshipType"] == "hasDeclaredLicense"
    }
    assert declared[SSHD]["simplelicensing_licenseExpression"] == "BSD-2-Clause AND ISC"
    custom = declared[LZMA]
    ref = custom["simplelicensing_licenseExpression"]
    assert ref.startswith("LicenseRef-")
    entry = custom["simplelicensing_customIdToUri"][0]
    assert entry["key"] == ref
    text = ids[entry["value"]]
    assert text["type"] == "simplelicensing_SimpleLicensingText"
    assert "PD-ish and GPL-2+" in text["simplelicensing_licenseText"]
    # identical expressions share one element
    exprs = [
        e["simplelicensing_licenseExpression"]
        for e in _of(doc, "simplelicensing_LicenseExpression")
    ]
    assert len(exprs) == len(set(exprs))


# --------------------------------------------------------------------------- security profile
def test_vex_matches_openvex(report: Report) -> None:
    """One VEX assessment per vulnerability match, with the OpenVEX status."""
    for options in (RenderOptions(), OPT_IN):
        doc = _doc(report, options)
        vex = _vex(doc)
        openvex = json.loads(render(report, "openvex", options))
        statuses = {
            (s["vulnerability"]["name"], s["products"][0]["identifiers"]["purl"]): s["status"]
            for s in openvex["statements"]
        }
        kinds = {
            "affects": "affected",
            "doesNotAffect": "not_affected",
            "fixedIn": "fixed",
            "underInvestigationFor": "under_investigation",
        }
        assert {k: kinds[v["relationshipType"]] for k, v in vex.items()} == statuses
        assert len(vex) == len(report.vulnerabilities)


def test_vex_details(report: Report) -> None:
    ids_default = _doc(report)
    vex = _vex(ids_default)
    ids = _by_id(ids_default)
    regresshion = vex[("CVE-2024-6387", SSHD)]
    assert regresshion["type"] == "security_VexAffectedVulnAssessmentRelationship"
    assert regresshion["security_actionStatement"].startswith("Upgrade openssh-server")
    assert ids[regresshion["suppliedBy"]]["type"] == "SoftwareAgent"
    upstream = vex[("CVE-2022-9999", NGINX)]
    assert upstream["security_justificationType"] == "vulnerableCodeNotPresent"
    assert ids[upstream["suppliedBy"]]["name"] == "Debian Project"  # the distro said so
    assert vex[("CVE-2023-0001", LIBC32)]["relationshipType"] == "underInvestigationFor"
    opted = _vex(_doc(report, OPT_IN))
    assert opted[("CVE-2023-0001", LIBC32)]["security_justificationType"] == (
        "vulnerableCodeNotInExecutePath"
    )
    # a KEV-listed vulnerability is never declared not affected
    assert opted[("CVE-2023-0002", LIBC32)]["relationshipType"] == "underInvestigationFor"


def test_vulnerability_assessments(report: Report) -> None:
    doc = _doc(report)
    ids = _by_id(doc)

    def assessed(type_: str) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        for e in _of(doc, type_):
            assert e["relationshipType"] == "hasAssessmentFor"
            out.setdefault(ids[e["from"]]["name"], []).append(e)
        return out

    v3 = assessed("security_CvssV3VulnAssessmentRelationship")
    assert v3["CVE-2024-6387"][0]["security_score"] == "8.1"
    assert v3["CVE-2024-6387"][0]["security_severity"] == "high"
    assert v3["CVE-2023-7777"][0]["security_severity"] == "high"  # derived from 7.8
    v4 = assessed("security_CvssV4VulnAssessmentRelationship")
    assert v4["CVE-2024-6387"][0]["security_severity"] == "critical"
    epss = assessed("security_EpssVulnAssessmentRelationship")
    assert epss["CVE-2024-3094"][0]["security_probability"] == "0.86"
    assert set(epss) == {"CVE-2024-6387", "CVE-2024-3094"}
    kev = assessed("security_ExploitCatalogVulnAssessmentRelationship")
    assert set(kev) == {"CVE-2024-6387", "CVE-2023-0002"}
    assert kev["CVE-2023-0002"][0]["security_exploited"] is True
    ssvc = assessed("security_SsvcVulnAssessmentRelationship")
    assert ssvc["CVE-2024-6387"][0]["security_decisionType"] == "act"
    assert ssvc["CVE-2024-3094"][0]["security_decisionType"] == "attend"
    vulns = {v["name"]: v for v in _of(doc, "security_Vulnerability")}
    assert vulns["CVE-2024-6387"]["security_publishedTime"] == "2024-07-01T13:15:00Z"
    assert vulns["CVE-2024-6387"]["security_modifiedTime"] == "2024-07-10T00:00:00Z"
    idents = {
        i["identifier"]: i["externalIdentifierType"]
        for i in vulns["CVE-2024-6387"]["externalIdentifier"]
    }
    assert idents == {"CVE-2024-6387": "cve", "DEBIAN-CVE-2024-6387": "securityOther"}
    associated = [
        r for r in _of(doc, "Relationship") if r["relationshipType"] == "hasAssociatedVulnerability"
    ]
    assert len(associated) == len(report.vulnerabilities)


# --------------------------------------------------------------------------- honesty and edges
def _odd_report() -> Report:
    """Missing and junk data: unknown OS, no supplier, no license, odd scores and dates."""
    base = build_report()
    pkg = Package(id="pkg:pypi/thing@1.0", type=PackageType.PYPI, name="thing", version="1.0")
    bare = Package(id="local-id-no-purl", type=PackageType.DEB, name="\x07bell\x00", version="")
    vulns = [
        Vulnerability(
            id="GHSA-xxxx-yyyy-zzzz",
            package=pkg.id,
            package_name="thing",
            installed_version="1.0",
            published="not a date",
            references=["javascript:alert(1)", "https://example.org/advisory"],
            cvss=[
                CVSSScore(version="3.1", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                CVSSScore(version="9.9", vector="FUTURE:1", base_score=5.0),
                CVSSScore(version="2.0", vector="AV:N/AC:L/Au:N/C:P/I:P/A:P", base_score=7.5),
                CVSSScore(version="3.1", vector="", base_score=5.0),
            ],
            epss=0.00000012,  # tiny float must stay a plain decimal, not 1.2e-07
            epss_percentile=None,
            kev=KEVInfo(),
        ),
        Vulnerability(
            id="CVE-2020-0001",
            package="pkg:deb/debian/ghost@1",  # matched package not in the inventory
            package_name="ghost",
            installed_version="1",
            epss=1.2e-07,
            epss_percentile=0.1,
        ),
    ]
    return base.model_copy(
        update={
            "os": base.os.model_copy(update={"id": "made-up-os", "version_id": None}),
            "packages": [pkg, bare],
            "services": [],
            "binaries": [],
            "threats": [],
            "attack_chains": [],
            "vulnerabilities": vulns,
        }
    )


def test_never_fabricates_fields() -> None:
    report = _odd_report()
    doc = _doc(report)
    validate_spdx3(doc)
    ids = _by_id(doc)
    os_pkg = next(
        p for p in _of(doc, "software_Package") if p["software_primaryPurpose"] == "operatingSystem"
    )
    assert "suppliedBy" not in os_pkg  # unknown distribution: no invented supplier
    assert "software_packageVersion" not in os_pkg
    thing = next(p for p in _of(doc, "software_Package") if p["name"] == "thing")
    assert "suppliedBy" not in thing
    bare = next(p for p in _of(doc, "software_Package") if p["name"] == "bell")
    assert "software_packageUrl" not in bare
    assert "software_packageVersion" not in bare
    assert not [
        r for r in _of(doc, "Relationship") if r["relationshipType"] == "hasDeclaredLicense"
    ]
    vuln = next(v for v in _of(doc, "security_Vulnerability") if v["name"].startswith("GHSA"))
    assert "security_publishedTime" not in vuln
    assert vuln["externalRef"][0]["locator"] == ["https://example.org/advisory"]
    # only the v2 score with a vector and a base score is asserted
    cvss = [e for e in doc["@graph"] if e["type"].startswith("security_Cvss")]
    assert [e["type"] for e in cvss] == ["security_CvssV2VulnAssessmentRelationship"]
    assert "security_severity" not in cvss[0]
    epss = _of(doc, "security_EpssVulnAssessmentRelationship")
    assert [e["security_probability"] for e in epss] == ["0.00000012"]  # needs a percentile too
    kev = _of(doc, "security_ExploitCatalogVulnAssessmentRelationship")
    assert len(kev) == 1
    # a match on a package outside the inventory is attached to the OS, not dropped
    ghost = next(
        r
        for r in _of(doc, "Relationship")
        if r["relationshipType"] == "hasAssociatedVulnerability"
        and ids[r["to"][0]]["name"] == "CVE-2020-0001"
    )
    assert ghost["from"] == os_pkg["spdxId"]


def test_hostile_strings_are_cleaned(hostile_report: Report) -> None:
    text = render(hostile_report, "spdx3")
    assert "\x00" not in text
    assert "\\u0007" not in text
    doc = json.loads(text)
    names = [e.get("name", "") for e in doc["@graph"]]
    assert all("\n" not in n for n in names)
    assert any(HOSTILE.split("\n")[0] in (e.get("summary") or "") for e in doc["@graph"])


def test_deterministic_and_distinct_namespace(report: Report) -> None:
    first = render(report, "spdx3")
    assert render(report, "spdx3") == first
    doc3 = json.loads(first)
    spdx3_ns = _of(doc3, "SpdxDocument")[0]["spdxId"].split("#")[0]
    spdx2_ns = json.loads(render(report, "spdx"))["documentNamespace"]
    assert spdx3_ns != spdx2_ns
    assert "/spdx3/" in spdx3_ns


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("host", "deployed"),
        ("container", "deployed"),
        ("dir", "analyzed"),
        ("tar", "analyzed"),
        ("docker-archive", "analyzed"),
        ("oci-dir", "analyzed"),
        ("oci-archive", "analyzed"),
        ("", "analyzed"),
    ],
)
def test_sbom_type_by_target(kind: str, expected: str) -> None:
    base = build_report()
    target = base.metadata.target.model_copy(update={"kind": kind})
    report = base.model_copy(
        update={"metadata": base.metadata.model_copy(update={"target": target})}
    )
    assert sbom_type(report) == expected
    assert _of(_doc(report), "software_Sbom")[0]["software_sbomType"] == [expected]


def test_huge_inventory_is_linear() -> None:
    """Thousands of packages render quickly and stay unique."""
    base = build_report()
    pkgs = [
        Package(
            id=f"pkg:deb/debian/p{i}@1?arch=amd64",
            purl=f"pkg:deb/debian/p{i}@1?arch=amd64",
            type=PackageType.DEB,
            name=f"p{i}",
            version="1",
            depends=[f"p{i - 1}"] if i else [],
        )
        for i in range(3000)
    ]
    doc = build_spdx3(base.model_copy(update={"packages": pkgs}), RenderOptions())
    deps = [r for r in _of(doc, "Relationship") if r["relationshipType"] == "dependsOn"]
    assert len(deps) == 2999
