"""Conformance profiles: format readers, checks, profile catalogues, output and CLI."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from reportdata import build_report
from typer.testing import CliRunner

from fsbuilder import build_dir
from startup_sbom import cli
from startup_sbom.conformance import PROFILES, Level, Status, evaluate, sbom_formats
from startup_sbom.conformance.checks import (
    AllOf,
    ComponentField,
    DocumentField,
    FormatAccepted,
    Practice,
    Relaxed,
    VulnerabilitiesDocumented,
)
from startup_sbom.conformance.engine import ProfileResult
from startup_sbom.conformance.facts import (
    READERS,
    ComponentFacts,
    CycloneDxReader,
    SbomFacts,
    Spdx3Reader,
    Spdx23Reader,
    hash_name,
    reachable,
)
from startup_sbom.errors import OutputError
from startup_sbom.models import Report
from startup_sbom.report import RenderOptions, render

runner = CliRunner()
SHA512 = "ab" * 64


def _facts(**kw: Any) -> SbomFacts:
    kw.setdefault("format_name", "CycloneDX")
    kw.setdefault("format_version", "1.6")
    kw.setdefault("paths", CycloneDxReader.PATHS)
    return SbomFacts(**kw)


def _status(result: ProfileResult, rid: str) -> Status:
    return next(r.outcome.status for r in result.results if r.requirement.id == rid)


def _complete_cdx() -> dict[str, Any]:
    """A CycloneDX 1.6 document that carries every field the profiles check."""
    contact = {"url": ["https://vendor.example"], "contact": [{"email": "sec@vendor.example"}]}
    bsi = [
        {"name": "bsi:component:filename", "value": "lib.so"},
        {"name": "bsi:component:executable", "value": "executable"},
        {"name": "bsi:component:archive", "value": "no archive"},
        {"name": "bsi:component:structured", "value": "structured"},
        {"name": "bsi:component:effectiveLicense", "value": "MIT"},
    ]

    def comp(ref: str) -> dict[str, Any]:
        return {
            "type": "library",
            "bom-ref": ref,
            "name": ref,
            "version": "1.0.0",
            "supplier": {"name": "Vendor"},
            "manufacturer": {"name": "Vendor", **contact},
            "purl": f"pkg:generic/{ref}@1.0.0",
            "licenses": [
                {"license": {"id": "MIT", "acknowledgement": "declared"}},
                {"expression": "MIT", "acknowledgement": "concluded"},
            ],
            "externalReferences": [
                {"type": "vcs", "url": "https://git.example/x"},
                {
                    "type": "distribution",
                    "url": "https://dl.example/x.tgz",
                    "hashes": [{"alg": "SHA-512", "content": SHA512}],
                },
            ],
            "hashes": [{"alg": "SHA-256", "content": "cd" * 32}],
            "properties": bsi,
        }

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "version": 1,
        "signature": {"algorithm": "ES256", "value": "x"},
        "metadata": {
            "timestamp": "2026-12-03T00:00:00Z",
            "lifecycles": [{"phase": "post-build"}],
            "authors": [{"name": "Ops Team"}],
            "manufacturer": {"name": "ACME", **contact},
            "tools": {"components": [{"name": "startup-sbom", "version": "2.0.7"}]},
            "component": comp("app"),
        },
        "components": [comp("lib")],
        "dependencies": [{"ref": "app", "dependsOn": ["lib"]}, {"ref": "lib", "dependsOn": []}],
        "compositions": [{"aggregate": "complete", "assemblies": ["app"]}],
        "vulnerabilities": [],
    }


# --------------------------------------------------------------------------- readers
def test_cyclonedx_reader_on_real_output(container_report: Report) -> None:
    facts = READERS["cyclonedx"].read(json.loads(render(container_report, "cyclonedx")))
    assert facts.label == "CycloneDX 1.6"
    assert facts.tools == [("startup-sbom", "2.0.0")]
    assert facts.sbom_version == "1"
    assert facts.sbom_uri
    assert facts.sbom_uri.startswith("urn:uuid:")
    assert len(facts.components) == len(container_report.packages) + 2  # container + OS
    assert all(c.reachable for c in facts.components)
    assert facts.authors == []  # never invented
    lzma = next(c for c in facts.components if c.name == "liblzma5")
    assert lzma.licenses_spdx is False  # "PD-ish and GPL-2+" is free text


def test_cyclonedx_reader_complete_document() -> None:
    facts = CycloneDxReader().read(_complete_cdx())
    assert facts.authors == ["Ops Team", "ACME"]
    assert facts.author_contact
    assert facts.signed
    assert facts.completeness_declared
    assert facts.generation_context == ["post-build"]
    assert facts.vulnerabilities == 0
    app = facts.components[0]
    assert app.creator_contact
    assert app.sha512
    assert app.hashes["sha256"] == "cd" * 32
    assert app.declared_licenses == ["MIT"]
    assert app.concluded_licenses == ["MIT"]
    assert app.source_uri
    assert app.deploy_uri
    assert app.has("property:bsi:component:executable")
    assert not app.has("property:bsi:component:nonsense")


def test_cyclonedx_reader_legacy_and_nested_shapes() -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "metadata": {
            "tools": [{"vendor": "x", "name": "old-tool", "version": "1"}],
            "lifecycles": [{"name": "custom-phase"}],
            "component": {"bom-ref": "root", "name": "root"},
        },
        "components": [
            {"bom-ref": "a", "name": "a", "components": [{"bom-ref": "b", "name": "b"}]},
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["a"]}],
    }
    facts = CycloneDxReader().read(doc)
    assert facts.tools == [("old-tool", "1")]
    assert facts.generation_context == ["custom-phase"]
    assert [c.name for c in facts.components] == ["root", "a", "b"]
    assert [c.reachable for c in facts.components] == [True, True, False]


@pytest.mark.parametrize("reader", sorted(READERS))
@pytest.mark.parametrize(
    "doc",
    [
        {},
        {"metadata": [], "components": "nope", "dependencies": None, "@graph": "x"},
        {"metadata": {"tools": {"components": [1, None, {"name": 5}]}, "component": "x"}},
        {"components": [None, 1, "x", {"name": None, "licenses": [{"license": "MIT"}]}]},
        {"@graph": [None, 1, {"type": "software_Package"}, {"from": 1, "relationshipType": "x"}]},
        {"packages": [{}, None], "relationships": [{"relationshipType": "DESCRIBES"}]},
        {"creationInfo": {"creators": [None, 5, "Tool:", "Person:"]}, "spdxVersion": 23},
    ],
    ids=["empty", "wrong-types", "junk-tools", "junk-components", "junk-graph", "junk-spdx2",
         "junk-creators"],
)  # fmt: skip
def test_readers_survive_garbage(reader: str, doc: dict[str, Any]) -> None:
    facts = READERS[reader].read(doc)
    assert isinstance(facts, SbomFacts)
    for c in facts.components:
        assert isinstance(c.label, str)


def test_spdx3_reader_reads_authors_originators_and_licences() -> None:
    doc = json.loads(render(build_report(), "spdx3"))
    graph = doc["@graph"]
    person = {
        "type": "Person",
        "spdxId": "urn:x#person",
        "creationInfo": "_:creationinfo",
        "name": "Jane",
        "externalIdentifier": [
            {"type": "ExternalIdentifier", "externalIdentifierType": "email", "identifier": "j@x"}
        ],
    }
    graph[0]["createdBy"].append(person["spdxId"])
    pkg = next(e for e in graph if e["type"] == "software_Package" and e["name"] == "sudo")
    pkg["originatedBy"] = [person["spdxId"]]
    pkg["verifiedUsing"] = [{"type": "Hash", "algorithm": "sha512", "hashValue": SHA512}]
    graph.append(person)
    graph.append(
        {
            "type": "Relationship",
            "spdxId": "urn:x#concluded",
            "creationInfo": "_:creationinfo",
            "from": pkg["spdxId"],
            "relationshipType": "hasConcludedLicense",
            "to": [next(e["spdxId"] for e in graph if e["type"].endswith("LicenseExpression"))],
        }
    )
    facts = Spdx3Reader().read(doc)
    assert facts.authors == ["Jane"]
    assert facts.author_contact
    assert facts.tools == [("startup-sbom", "2.0.0")]
    assert facts.generation_context == ["analyzed"]
    assert facts.completeness_declared  # inventory edges say noAssertion
    sudo = next(c for c in facts.components if c.name == "sudo")
    assert sudo.creator_contact
    assert sudo.sha512
    assert sudo.concluded_licenses
    assert sudo.declared_licenses == ["ISC"]


def test_spdx23_reader_unknowns_and_contacts() -> None:
    doc = json.loads(render(build_report(), "spdx"))
    doc["creationInfo"]["creators"].append("Person: Jane Doe (jane@example.org)")
    doc["packages"][1]["originator"] = "Organization: Upstream (dev@upstream.example)"
    doc["packages"][1]["checksums"] = [{"algorithm": "SHA512", "checksumValue": SHA512}]
    facts = Spdx23Reader().read(doc)
    assert facts.format_version == "2.3"
    assert facts.authors == ["Jane Doe (jane@example.org)"]
    assert facts.author_contact
    assert facts.vulnerabilities is None
    os_pkg = facts.components[0]
    assert {"version", "licenses"} <= os_pkg.unknown or "licenses" in os_pkg.unknown
    assert facts.components[1].creator_contact
    assert facts.components[1].sha512


def test_helpers() -> None:
    assert hash_name("SHA-512") == hash_name("sha512") == hash_name("SHA512") == "sha512"
    assert reachable(["a"], {"a": ["b"], "b": ["a", "c"], "x": ["y"]}) == {"a", "b", "c"}
    assert reachable([], {"a": ["b"]}) == set()
    facts = _facts()
    assert facts.path("property:bsi:x") == "components[].properties[name=bsi:x]"
    assert facts.path("no-such-key") == "no-such-key"


# --------------------------------------------------------------------------- checks
def test_component_field_paths() -> None:
    check = ComponentField("supplier", "a supplier", allow_unknown=True)
    assert check.evaluate(_facts(), build_report()).status is Status.NOT_MET  # no components
    comps = [
        ComponentFacts(label="a", supplier="S"),
        ComponentFacts(label="b", unknown={"supplier"}),
    ]
    met = check.evaluate(_facts(components=comps), build_report())
    assert met.status is Status.MET
    assert "explicitly marked unknown" in met.detail
    strict = ComponentField("supplier", "a supplier").evaluate(
        _facts(components=comps), build_report()
    )
    assert strict.status is Status.NOT_MET
    assert (strict.covered, strict.total, strict.examples) == (1, 2, ("b",))
    many = [ComponentFacts(label=f"c{i:03}") for i in range(500)]
    out = ComponentField("name", "a name").evaluate(_facts(components=many), build_report())
    assert len(out.examples) == 5  # bounded, never the whole inventory


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("CycloneDX", "1.6", Status.MET),
        ("CycloneDX", "1.7", Status.MET),
        ("CycloneDX", "1.10", Status.MET),
        ("CycloneDX", "1.5", Status.NOT_MET),
        ("CycloneDX", "unknown", Status.NOT_MET),
        ("CycloneDX", "", Status.NOT_MET),
        ("SPDX", "3.0.1", Status.MET),
        ("SPDX", "3.0", Status.NOT_MET),
        ("SPDX", "2.3", Status.NOT_MET),
        ("SWID", "1", Status.NOT_MET),
    ],
)
def test_format_accepted(name: str, version: str, expected: Status) -> None:
    check = FormatAccepted({"CycloneDX": "1.6", "SPDX": "3.0.1"})
    facts = _facts(format_name=name, format_version=version)
    assert check.evaluate(facts, build_report()).status is expected


def test_relaxed_all_of_and_practice() -> None:
    report = build_report()
    present = _facts(timestamp="2026-01-01T00:00:00Z")
    relaxed = Relaxed(DocumentField("timestamp", "timestamp"), "cannot know")
    assert relaxed.evaluate(present, report).status is Status.MET
    missing = relaxed.evaluate(_facts(), report)
    assert missing.status is Status.NOT_APPLICABLE
    assert missing.detail.startswith("cannot know")
    practice = Practice("process")
    assert practice.evaluate(present, report).status is Status.NOT_APPLICABLE
    assert practice.field_path(present) == "(process requirement)"
    both = AllOf(DocumentField("timestamp", "t"), practice)
    assert both.evaluate(present, report).status is Status.NOT_APPLICABLE
    assert AllOf(both, DocumentField("sbom_uri", "u")).evaluate(present, report).status is (
        Status.NOT_MET
    )
    assert AllOf(DocumentField("timestamp", "t")).evaluate(present, report).status is Status.MET


def test_vulnerabilities_documented() -> None:
    check = VulnerabilitiesDocumented()
    report = build_report()
    assert check.evaluate(_facts(vulnerabilities=0), report).status is Status.MET
    assert check.evaluate(_facts(vulnerabilities=None), report).status is Status.NOT_MET
    no_sources = report.model_copy(deep=True)
    no_sources.metadata.coverage.vulnerability_sources = []
    out = check.evaluate(_facts(vulnerabilities=3), no_sources)
    assert out.status is Status.NOT_MET
    assert "no vulnerability source" in out.detail


# --------------------------------------------------------------------------- profiles
def test_catalogues_are_well_formed() -> None:
    assert set(PROFILES) == {"ntia", "cisa", "bsi-tr-03183", "cra"}
    for profile in PROFILES.values():
        assert profile.url.startswith("https://")
        ids = [r.id for r in profile.requirements]
        assert len(ids) == len(set(ids)), profile.id
        for req in profile.requirements:
            assert req.title
            assert req.section
            assert isinstance(req.level, Level)


def test_complete_document_passes_strict_everywhere() -> None:
    facts = CycloneDxReader().read(_complete_cdx())
    for profile in PROFILES.values():
        result = ProfileResult.judge(profile, "cyclonedx", facts, build_report())
        assert not result.strict_failures, [r.requirement.id for r in result.strict_failures]
        # everything a document can show is met; only process duties remain not applicable
        for r in result.results:
            if r.outcome.status is not Status.MET:
                assert r.field_path == "(process requirement)", r.requirement.id


def test_degrading_a_field_fails_only_its_requirements() -> None:
    doc = copy.deepcopy(_complete_cdx())
    del doc["components"][0]["purl"]
    facts = CycloneDxReader().read(doc)
    result = ProfileResult.judge(PROFILES["bsi-tr-03183"], "cyclonedx", facts, build_report())
    assert [r.requirement.id for r in result.strict_failures] == ["BSI-CA3"]
    doc["specVersion"] = "1.5"
    result = ProfileResult.judge(
        PROFILES["bsi-tr-03183"], "cyclonedx", CycloneDxReader().read(doc), build_report()
    )
    assert _status(result, "BSI-F1") is Status.NOT_MET


def test_scan_limited_requirements_are_never_failures(report: Report) -> None:
    """Our outputs never claim an author, signature or package-archive hash."""
    result = evaluate(report, ["cisa", "bsi-tr-03183"], ["cyclonedx", "spdx3", "spdx"])
    for p in result.results:
        for rid in ("CISA-M1", "CISA-M2", "CISA-C3", "BSI-S1", "BSI-C6", "BSI-C7"):
            if rid.split("-")[0].lower() in p.profile.id:
                assert _status(p, rid) is Status.NOT_APPLICABLE, (p.sbom_format, rid)
        for r in p.results:
            if r.outcome.status is Status.NOT_APPLICABLE:
                assert r.outcome.detail
            assert r.field_path


def test_format_specific_results(report: Report) -> None:
    result = evaluate(report, ["bsi-tr-03183", "cisa", "cra"], ["spdx", "spdx3"])
    by = {(p.sbom_format, p.profile.id): p for p in result.results}
    assert _status(by["spdx", "bsi-tr-03183"], "BSI-F1") is Status.NOT_MET
    assert _status(by["spdx3", "bsi-tr-03183"], "BSI-F1") is Status.MET
    assert _status(by["spdx3", "cisa"], "CISA-M5") is Status.MET  # sbomType
    assert _status(by["spdx", "cisa"], "CISA-M5") is Status.NOT_MET
    assert _status(by["spdx", "cisa"], "CISA-M9") is Status.NOT_MET  # no version field
    assert _status(by["spdx", "cra"], "CRA-I.II.1-d") is Status.NOT_MET
    assert _status(by["spdx3", "cra"], "CRA-I.II.1-d") is Status.MET
    assert _status(by["spdx3", "bsi-tr-03183"], "BSI-SA1") is Status.MET


def test_evaluate_inputs() -> None:
    report = build_report()
    with pytest.raises(OutputError, match="unknown conformance profile"):
        evaluate(report, ["ntia", "iso-9001"])
    assert sbom_formats([]) == ["cyclonedx"]
    assert sbom_formats(["json", "markdown"]) == ["cyclonedx"]
    assert sbom_formats(["spdx3", "json", "spdx3", "cyclonedx"]) == ["spdx3", "cyclonedx"]
    result = evaluate(report, ["ntia", "ntia"])
    assert [(p.profile.id, p.sbom_format) for p in result.results] == [("ntia", "cyclonedx")]
    assert evaluate(report, []).results == []


def test_strict_counts_only_must(report: Report) -> None:
    result = evaluate(report, ["cisa"], ["spdx"])
    for _p, r in result.strict_failures:
        assert r.requirement.level is Level.MUST
        assert r.outcome.status is Status.NOT_MET
    should = [r for p in result.results for r in p.results if r.requirement.level is Level.SHOULD]
    assert any(r.outcome.status is Status.NOT_MET for r in should)  # CISA-P4
    assert not any(r.strict_failure for r in should)
    assert len(result.failure_lines()) == len(result.strict_failures)


def test_cdx_spec_is_honoured(report: Report) -> None:
    old = evaluate(report, ["bsi-tr-03183"], [], RenderOptions(cdx_spec="1.5"))
    new = evaluate(report, ["bsi-tr-03183"], [], RenderOptions(cdx_spec="1.6"))
    assert _status(old.results[0], "BSI-F1") is Status.NOT_MET
    assert _status(new.results[0], "BSI-F1") is Status.MET


# --------------------------------------------------------------------------- outputs
def test_json_output(report: Report) -> None:
    result = evaluate(report, ["ntia", "cra"], ["spdx3"])
    text = result.to_json()
    assert text == evaluate(report, ["ntia", "cra"], ["spdx3"]).to_json()  # deterministic
    doc = json.loads(text)
    assert doc["sbomKind"] == "analysed"
    assert doc["scanId"] == report.metadata.scan_id
    assert [p["profile"] for p in doc["profiles"]] == ["ntia", "cra"]
    for p in doc["profiles"]:
        assert p["sbom"] == {"format": "spdx3", "spec": "SPDX 3.0.1"}
        assert sum(p["summary"].values()) == len(p["requirements"])
        for r in p["requirements"]:
            assert r["status"] in {"met", "not_met", "not_applicable"}
            assert r["fieldPath"]
            assert r["level"] in {"must", "should", "may"}
    ntia = doc["profiles"][0]["requirements"]
    supplier = next(r for r in ntia if r["id"] == "NTIA-DF-1")
    assert supplier["coverage"]["total"] == len(report.packages) + 1


def test_markdown_is_escaped(hostile_report: Report) -> None:
    text = evaluate(hostile_report, ["ntia", "bsi-tr-03183"], ["cyclonedx"]).to_markdown()
    assert text.startswith("## SBOM conformance\n")
    assert "<script>" not in text
    for line in text.splitlines():
        if line.startswith(("| NTIA-", "| BSI-")):
            # 7 columns → 8 unescaped pipes; data pipes are escaped
            assert line.replace("\\|", "").count("|") == 8, line


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_write_is_atomic_and_refuses_symlinks(report: Report, tmp_path: Path) -> None:
    result = evaluate(report, ["cra"])
    written = result.write(tmp_path / "out")
    assert [p.name for p in written] == ["conformance.json", "conformance.md"]
    (tmp_path / "evil").mkdir()
    (tmp_path / "evil" / "conformance.json").symlink_to(tmp_path / "target")
    with pytest.raises(OutputError, match="symlink"):
        result.write(tmp_path / "evil")
    assert not (tmp_path / "target").exists()


# --------------------------------------------------------------------------- CLI
DPKG = """\
Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.15-2
Maintainer: Matthias Klose <doko@debian.org>
Description: GNU Bourne Again SHell
"""
BASE = ["--sources", "none", "--no-eol", "--no-epss", "--no-kev", "--no-language-packages",
        "--offline", "--no-live", "-q"]  # fmt: skip


@pytest.fixture
def rootfs(tmp_path: Path) -> Path:
    return build_dir(
        tmp_path / "root",
        {"/etc/os-release": 'ID=debian\nVERSION_ID="12"\n', "/var/lib/dpkg/status": DPKG},
    )


def test_cli_profiles_write_files(rootfs: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    res = runner.invoke(
        cli.app,
        ["scan", f"dir:{rootfs}", *BASE, "-f", "spdx3", "--profile", "ntia",
         "--profile", "bsi-tr-03183", "-o", str(out)],
    )  # fmt: skip
    assert res.exit_code == 0, res.output
    doc = json.loads((out / "conformance.json").read_text())
    assert [(p["profile"], p["sbom"]["format"]) for p in doc["profiles"]] == [
        ("ntia", "spdx3"),
        ("bsi-tr-03183", "spdx3"),
    ]
    assert (out / "conformance.md").read_text().startswith("## SBOM conformance")
    assert (out / "sbom.spdx3.json").exists()


def test_cli_profile_without_sbom_format_judges_cyclonedx(rootfs: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    res = runner.invoke(
        cli.app, ["scan", f"dir:{rootfs}", *BASE, "--profile", "cra", "-o", str(out)]
    )
    assert res.exit_code == 0, res.output
    doc = json.loads((out / "conformance.json").read_text())
    assert doc["profiles"][0]["sbom"]["format"] == "cyclonedx"
    assert sorted(p.name for p in out.iterdir()) == ["conformance.json", "conformance.md"]


def test_cli_profile_strict_exits_1(rootfs: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    res = runner.invoke(
        cli.app,
        ["scan", f"dir:{rootfs}", *BASE[:-1], "--profile", "bsi-tr-03183", "--profile-strict",
         "-f", "spdx", "-o", str(out)],
    )  # fmt: skip
    assert res.exit_code == 1, res.output
    assert "conformance: bsi-tr-03183 (SPDX 2.3) BSI-F1" in res.output
    assert (out / "conformance.json").exists()  # written before failing


@pytest.mark.parametrize(
    "args",
    [
        ["--profile-strict"],
        ["--profile", "ntia", "-f", "json", "-o", "-"],
        ["--profile", "iso-27001"],
        ["--profile", ""],
    ],
    ids=["strict-alone", "stdout", "unknown", "empty"],
)
def test_cli_usage_errors(rootfs: Path, tmp_path: Path, args: list[str]) -> None:
    res = runner.invoke(cli.app, ["scan", f"dir:{rootfs}", *BASE, *args])
    assert res.exit_code == 2, res.output


# --------------------------------------------------------------------------- sbomqs cross-check
def _crosscheck() -> Any:
    import importlib.util

    path = Path(__file__).parents[2] / ".github" / "scripts" / "sbomqs_crosscheck.py"
    spec = importlib.util.spec_from_file_location("sbomqs_crosscheck", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sbomqs(**fields: list[int]) -> dict[str, Any]:
    return {
        "sections": [
            {"section_data_field": name, "score": score}
            for name, scores in fields.items()
            for score in scores
        ]
    }


@pytest.fixture
def conformance_json(report: Report, tmp_path: Path) -> Path:
    path = tmp_path / "conformance.json"
    path.write_text(evaluate(report, ["ntia"], ["spdx3"]).to_json())
    return path


def test_crosscheck_compare(conformance_json: Path) -> None:
    mod = _crosscheck()
    doc = json.loads(conformance_json.read_text())
    theirs = _sbomqs(
        **{"Package Name": [10, 10], "Package Version": [10, 0], "Timestamp": [10]},
        Dependencies=[0],
    )
    rows = {r[0]: r for r in mod.compare(doc, "ntia", "spdx3", theirs)}
    assert rows["NTIA-DF-2"][3] == "agree"
    assert rows["NTIA-DF-3"][3] == "DISAGREE"  # we say met, one sbomqs element failed
    assert rows["NTIA-DF-5"][3].startswith("known difference")
    assert "NTIA-DF-1" not in rows  # sbomqs did not judge it
    assert mod.sbomqs_status({"sections": [None, 1, {"score": 10}]}) == {"": True}
    with pytest.raises(ValueError, match="no cisa result"):
        mod.compare(doc, "cisa", "spdx3", theirs)


def test_crosscheck_main(
    conformance_json: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _crosscheck()
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_sbomqs(**{"Package Name": [10]})))
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(_sbomqs(**{"Package Name": [0]})))
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert mod.main([str(conformance_json), f"ntia:spdx3:{good}"]) == 0
    assert "| NTIA-DF-2 | met | met | agree |" in summary.read_text()
    assert mod.main([str(conformance_json), f"ntia:spdx3:{bad}"]) == 1
    assert mod.main([str(conformance_json)]) == 2  # nothing to compare
    assert mod.main([str(conformance_json), "ntia:spdx3"]) == 2  # malformed spec
    assert mod.main([str(conformance_json), f"ntia:spdx3:{tmp_path / 'missing.json'}"]) == 2
    (tmp_path / "junk.json").write_text("{not json")
    assert mod.main([str(conformance_json), f"ntia:spdx3:{tmp_path / 'junk.json'}"]) == 2
