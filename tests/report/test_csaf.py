"""CSAF 2.0 VEX output, and how ingested VEX statements flow into every VEX output."""

from __future__ import annotations

import json
from typing import Any

import pytest
from reportdata import LIBC32, LZMA, NGINX, SSHD, SUDO, build_report, validate_schema

from startup_sbom.models import KEVInfo, Report, VexClaim, VexOrigin, VulnStatus
from startup_sbom.report import RenderOptions, render
from startup_sbom.report.csaf import product_id
from startup_sbom.report.native import status_label

SCHEMA = "csaf-2.0.schema.json"
VARIANTS = {"plain": {}, "container": {"container": True}, "hostile": {"hostile": True}}


def _csaf(report: Report, **kw: Any) -> dict[str, Any]:
    return json.loads(render(report, "csaf-vex", RenderOptions(**kw)))


def _openvex(report: Report, **kw: Any) -> dict[tuple[str, str], dict[str, Any]]:
    doc = json.loads(render(report, "openvex", RenderOptions(**kw)))
    return {(s["vulnerability"]["name"], s["products"][0]["@id"]): s for s in doc["statements"]}


def _status_of(doc: dict[str, Any]) -> dict[tuple[str, str], str]:
    out = {}
    for v in doc["vulnerabilities"]:
        name = v.get("cve") or v["ids"][0]["text"]
        for category, pids in v["product_status"].items():
            for pid in pids:
                out[(name, pid)] = category
    return out


def _profile_errors(doc: dict[str, Any]) -> list[str]:
    """The csaf_vex profile rules the JSON schema cannot express (CSAF 2.0 §4.5, §6.1)."""
    errors = []
    defined = {p["product_id"] for p in doc["product_tree"]["full_product_names"]}
    if len(defined) != len(doc["product_tree"]["full_product_names"]):
        errors.append("duplicate product id")
    for v in doc["vulnerabilities"]:
        name = v.get("cve") or v.get("ids")
        if not name:
            errors.append("vulnerability without cve or ids")
        if not v.get("notes"):
            errors.append(f"{name}: no notes")
        seen: set[str] = set()
        for pids in v["product_status"].values():
            for pid in pids:
                if pid not in defined:
                    errors.append(f"{name}: undefined product {pid}")
                if pid in seen:
                    errors.append(f"{name}: contradicting status for {pid}")
                seen.add(pid)
        flagged = {p for f in v.get("flags", []) for p in f["product_ids"]}
        impact = {
            p for t in v.get("threats", []) if t["category"] == "impact" for p in t["product_ids"]
        }
        remedied = {p for r in v.get("remediations", []) for p in r["product_ids"]}
        status = v["product_status"]
        errors.extend(
            f"{name}: not affected without impact statement"
            for pid in status.get("known_not_affected", [])
            if pid not in flagged | impact
        )
        errors.extend(
            f"{name}: affected without action statement"
            for pid in status.get("known_affected", [])
            if pid not in remedied
        )
    return errors


@pytest.mark.parametrize("flag", [False, True])
@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_csaf_validates(variant: str, flag: bool) -> None:
    doc = _csaf(build_report(**VARIANTS[variant]), vex_not_affected_unreachable=flag)
    validate_schema(doc, SCHEMA)
    assert _profile_errors(doc) == []
    assert doc["document"]["category"] == "csaf_vex"
    assert doc["document"]["csaf_version"] == "2.0"


def test_csaf_empty_report_is_valid() -> None:
    doc = _csaf(Report(metadata=build_report().metadata))
    validate_schema(doc, SCHEMA)
    assert "vulnerabilities" not in doc  # the schema forbids an empty list
    assert doc["document"]["notes"][0]["text"].startswith("No vulnerabilities")


def test_csaf_agrees_with_openvex(report: Report) -> None:
    to_csaf = {
        "affected": "known_affected",
        "not_affected": "known_not_affected",
        "fixed": "fixed",
        "under_investigation": "under_investigation",
    }
    for flag in (False, True):
        csaf = _status_of(_csaf(report, vex_not_affected_unreachable=flag))
        openvex = _openvex(report, vex_not_affected_unreachable=flag)
        assert len(csaf) == len(openvex)
        for v in report.vulnerabilities:
            pid = product_id(v.package)
            ov = next(
                s
                for (name, _), s in openvex.items()
                if name == v.id and s["products"][0]["identifiers"]["purl"] == v.package
            )
            assert csaf[(v.id, pid)] == to_csaf[ov["status"]], v.id


def test_csaf_semantics(report: Report) -> None:
    doc = _csaf(report)
    status = _status_of(doc)
    assert status[("CVE-2024-6387", product_id(SSHD))] == "known_affected"
    assert status[("CVE-2023-0001", product_id(LIBC32))] == "under_investigation"
    assert status[("CVE-2023-0002", product_id(LIBC32))] == "under_investigation"  # KEV
    assert status[("CVE-2022-9999", product_id(NGINX))] == "known_not_affected"
    by_cve = {v["cve"]: v for v in doc["vulnerabilities"]}
    sshd = by_cve["CVE-2024-6387"]
    assert sshd["remediations"][0]["category"] == "vendor_fix"
    assert sshd["remediations"][0]["details"].startswith("Upgrade openssh-server")
    assert sshd["scores"][0]["cvss_v3"]["baseSeverity"] in {"HIGH", "CRITICAL"}
    assert sshd["ids"] == [{"system_name": "DEBIAN", "text": "DEBIAN-CVE-2024-6387"}]
    assert by_cve["CVE-2022-9999"]["flags"][0]["label"] == "vulnerable_code_not_present"
    products = {p["product_id"]: p for p in doc["product_tree"]["full_product_names"]}
    assert products[product_id(SSHD)]["product_identification_helper"]["purl"] == SSHD
    opt = _status_of(_csaf(report, vex_not_affected_unreachable=True))
    assert opt[("CVE-2023-0001", product_id(LIBC32))] == "known_not_affected"
    assert opt[("CVE-2023-0002", product_id(LIBC32))] == "under_investigation"  # never for KEV
    assert render(report, "csaf-vex") == render(report, "csaf-vex")  # deterministic


# --------------------------------------------------------------------------- ingested VEX
def _with_vex() -> Report:
    r = build_report(hostile=True)
    by = {(v.id, v.package): v for v in r.vulnerabilities}
    rh = VexClaim(
        origin=VexOrigin.VENDOR,
        author="Red Hat Product Security",
        source="https://security.access.redhat.com/data/csaf/v2/vex/2024/cve-2024-3094.json",
        status=VulnStatus.NOT_AFFECTED,
        justification="vulnerable_code_not_present",
        product="red_hat_enterprise_linux_9:xz-libs",
    )
    xz = by[("CVE-2024-3094", LZMA)]
    xz.status, xz.status_before_vex, xz.vex = VulnStatus.NOT_AFFECTED, VulnStatus.AFFECTED, [rh]
    # SUSE-style: not affected with no justification flag
    sudo = by[("CVE-2023-7777", SUDO)]
    suse = rh.model_copy(update={"author": "SUSE", "justification": None, "statement": "<b>x"})
    sudo.status, sudo.status_before_vex, sudo.vex = (
        VulnStatus.NOT_AFFECTED,
        VulnStatus.AFFECTED,
        [suse],
    )
    # operator says affected, although nothing reaches the package
    user = VexClaim(
        origin=VexOrigin.USER,
        source="ours.json (sha256:0123456789ab)",
        status=VulnStatus.AFFECTED,
        product="pkg:deb/debian/libc6",
        action="Patch libc6 this week.",
    )
    by[("CVE-2023-0001", LIBC32)].vex = [user]
    # vendor not_affected refused because of KEV
    refused = rh.model_copy(
        update={"applied": False, "note": "not applied: the CVE is in CISA KEV"}
    )
    kev = by[("CVE-2023-0002", LIBC32)]
    kev.kev = KEVInfo(date_added="2024-02-02")
    kev.vex = [refused]
    return r


def test_ingested_vex_in_openvex_and_csaf() -> None:
    r = _with_vex()
    ov = {name: s for (name, _), s in _openvex(r).items()}
    assert ov["CVE-2024-3094"]["status"] == "not_affected"
    assert ov["CVE-2024-3094"]["justification"] == "vulnerable_code_not_present"
    assert ov["CVE-2024-3094"]["impact_statement"].startswith("Red Hat Product Security VEX (")
    assert ov["CVE-2023-7777"]["status"] == "not_affected"
    assert "justification" not in ov["CVE-2023-7777"]  # impact statement only
    assert ov["CVE-2023-0001"]["status"] == "affected"  # operator VEX beats reachability
    assert ov["CVE-2023-0001"]["action_statement"] == "Patch libc6 this week."
    assert ov["CVE-2023-0002"]["status"] == "under_investigation"  # refused claim ignored
    validate_schema(json.loads(render(r, "openvex")), "openvex-0.2.0.schema.json")

    doc = _csaf(r)
    validate_schema(doc, SCHEMA)
    assert _profile_errors(doc) == []
    status = _status_of(doc)
    assert status[("CVE-2023-7777", product_id(SUDO))] == "known_not_affected"
    assert status[("CVE-2023-0001", product_id(LIBC32))] == "known_affected"
    sudo = next(v for v in doc["vulnerabilities"] if v.get("cve") == "CVE-2023-7777")
    assert "flags" not in sudo
    assert sudo["threats"][0]["details"].startswith("SUSE VEX")


def test_ingested_vex_in_cdx_vex_and_human_reports() -> None:
    r = _with_vex()
    cdx = json.loads(render(r, "cdx-vex"))
    by = {v["id"]: v for v in cdx["vulnerabilities"]}
    assert by["CVE-2024-3094"]["analysis"]["justification"] == "code_not_present"
    assert by["CVE-2023-7777"]["analysis"]["state"] == "not_affected"
    assert "justification" not in by["CVE-2023-7777"]["analysis"]
    assert by["CVE-2023-0001"]["analysis"]["state"] == "exploitable"
    labels = {v.id: status_label(v) for v in r.vulnerabilities}
    assert labels["CVE-2024-3094"] == "not_affected (vendor VEX: Red Hat Product Security)"
    assert labels["CVE-2023-0001"] == "affected"
    assert "refused, CVE is in KEV" in labels["CVE-2023-0002"]
    assert labels["CVE-2024-6387"] == "affected"
    assert "vendor VEX: Red Hat Product Security" in render(r, "markdown")
    assert "vendor VEX: Red Hat Product Security" in render(r, "html")


def test_cli_writes_csaf_vex(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from startup_sbom import cli

    monkeypatch.setenv("STARTUP_SBOM_CACHE_DIR", str(tmp_path / "cache"))
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    out = tmp_path / "out"
    args = ["scan", f"dir:{root}", "--offline", "--sources", "none", "--no-eol", "-q"]
    result = CliRunner().invoke(cli.app, [*args, "-f", "csaf-vex", "-o", str(out)])
    assert result.exit_code == 0, result.output
    doc = json.loads((out / "vex.csaf.json").read_text())
    validate_schema(doc, SCHEMA)
    streamed = CliRunner().invoke(cli.app, [*args, "-f", "csaf-vex", "-o", "-"])
    assert json.loads(streamed.output)["document"]["category"] == "csaf_vex"
