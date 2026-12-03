"""Enrich mode end to end: scan an fsbuilder rootfs, merge it into other tools' SBOMs."""

from __future__ import annotations

import json
import sys
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from enrichdata import FIXTURES
from reportdata import SSHD, build_report
from typer.testing import CliRunner

from startup_sbom import cli
from startup_sbom.enrich import ComponentInsights, Enrichment, parse_sbom
from startup_sbom.models import Report, SSVCDecision
from startup_sbom.report import RenderOptions, render
from startup_sbom.report.native import scan_uuid

SPECS = {"1.5": SchemaVersion.V1_5, "1.6": SchemaVersion.V1_6, "1.7": SchemaVersion.V1_7}
INPUTS = ["syft-cyclonedx.json", "trivy-cyclonedx.json", "syft-spdx.json", "spdx3-sample.json"]
ZLIB = "pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?arch=amd64&distro=debian-12&upstream=zlib"
BASE = ["--offline", "--sources", "none", "--no-eol", "--no-epss", "--no-kev", "--no-live"]
BAD_PURL_SPDX = json.dumps(
    {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"SPDXID": "x", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:"}]}
        ],
    }
).encode()

Doc = Callable[[str], dict[str, Any]]


# --------------------------------------------------------------------------- helpers
def _enrich(report: Report, source: str | dict[str, Any], spec: str = "1.6") -> dict[str, Any]:
    enrichment = _load(source)
    enrichment.attach(report)
    text = render(report, "cyclonedx", RenderOptions(cdx_spec=spec, overlay=enrichment))
    _valid(text, spec)
    doc: dict[str, Any] = json.loads(text)
    return doc


def _load(source: str | dict[str, Any]) -> Enrichment:
    if isinstance(source, str):
        return Enrichment.load(FIXTURES / source)
    return Enrichment(parse_sbom(json.dumps(source).encode(), name="inline.json"))


def _valid(text: str, spec: str) -> None:
    errors = JsonStrictValidator(SPECS[spec]).validate_str(text, all_errors=True)
    assert errors is None, [repr(e)[:400] for e in errors]


def _walk(comps: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    for c in comps:
        yield c
        yield from _walk(c.get("components", []))


def _all(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every component of a CycloneDX JSON document by bom-ref (root included)."""
    root = doc.get("metadata", {}).get("component")
    comps = list(_walk([root] if root else [])) + list(_walk(doc.get("components", [])))
    return {c["bom-ref"]: c for c in comps}


def _props(obj: dict[str, Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for p in obj.get("properties", []):
        out.setdefault(p["name"], []).append(p["value"])
    return out


def _input_refs(name: str) -> set[str]:
    bom = Enrichment.load(FIXTURES / name).source.bom
    refs = {str(c.bom_ref) for c in bom.components}
    stack = list(bom.components)
    while stack:
        c = stack.pop()
        refs.add(str(c.bom_ref))
        stack.extend(c.components)
    if bom.metadata.component is not None:
        refs.add(str(bom.metadata.component.bom_ref))
    return refs


# --------------------------------------------------------------------------- every input
@pytest.mark.parametrize("spec", sorted(SPECS))
@pytest.mark.parametrize("name", INPUTS)
def test_no_input_component_is_lost_and_output_validates(
    report: Report, name: str, spec: str
) -> None:
    doc = _enrich(report, name, spec)
    out = _all(doc)
    assert _input_refs(name) <= set(out)
    root_ref = doc["metadata"]["component"]["bom-ref"]
    for ref, comp in out.items():
        if ref == root_ref:
            continue
        props = _props(comp)
        assert props["startup-sbom:observed"] in (["true"], ["false"]), ref
        assert props["startup-sbom:join"][0] in ("matched", "only-in-input", "only-in-scan")
    refs = [c["bom-ref"] for c in _walk(doc["components"])]
    assert len(refs) == len(set(refs))  # bom-refs stay unique


@pytest.mark.parametrize("name", INPUTS)
def test_metadata_tools_serial_and_bom_link(report: Report, name: str) -> None:
    enrichment = Enrichment.load(FIXTURES / name)
    doc = _enrich(report, name)
    tools = {t["name"] for t in doc["metadata"]["tools"]["components"]}
    assert "startup-sbom" in tools
    assert len(tools) == 2  # the input's generator is listed too
    assert all(t.get("version") for t in doc["metadata"]["tools"]["components"])
    assert doc["serialNumber"] == scan_uuid(report, "enrich").urn
    assert doc["serialNumber"] != scan_uuid(report).urn  # not the plain SBOM's serial
    assert doc["version"] == 1
    assert doc["metadata"]["timestamp"]
    assert doc["metadata"]["lifecycles"] == [{"phase": "post-build"}]
    bom_refs = [e for e in doc["externalReferences"] if e["type"] == "bom"]
    assert len(bom_refs) == 1
    hashes = {h["alg"]: h["content"] for h in bom_refs[0]["hashes"]}
    assert hashes == {"SHA-256": enrichment.source.sha256, "SHA-512": enrichment.source.sha512}
    meta = _props(doc["metadata"])
    summary = enrichment.attach(report)
    assert meta["startup-sbom:enrich:matched"] == [str(summary.matched)]
    assert meta["startup-sbom:enrich:only-in-input"] == [str(summary.only_in_input)]
    assert meta["startup-sbom:enrich:only-in-scan"] == [str(summary.only_in_scan)]
    assert meta["startup-sbom:enrich:input"] == [enrichment.source.label]


def test_bom_link_forms(report: Report, fixture_doc: Doc) -> None:
    link = lambda d: next(e["url"] for e in d["externalReferences"] if e["type"] == "bom")  # noqa: E731
    assert link(_enrich(report, "syft-cyclonedx.json")) == (
        "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1"
    )
    assert link(_enrich(report, "syft-spdx.json")).startswith("https://anchore.com/syft/dir/")
    no_serial = fixture_doc("syft-cyclonedx.json")
    del no_serial["serialNumber"]
    assert link(_enrich(report, no_serial)) == "inline.json"
    bad_serial = fixture_doc("syft-cyclonedx.json")
    bad_serial["serialNumber"] = "urn:uuid:not-a-uuid"
    assert link(_enrich(report, bad_serial)) == "inline.json"


# --------------------------------------------------------------------------- Syft
def test_syft_join_and_properties(report: Report) -> None:
    doc = _enrich(report, "syft-cyclonedx.json")
    out = _all(doc)
    by_name = {c["name"]: c for c in out.values() if c["type"] != "operating-system"}

    ssh = _props(by_name["openssh-server"])
    assert ssh["startup-sbom:observed"] == ["true"]
    assert ssh["startup-sbom:join:method"] == ["purl"]
    assert ssh["startup-sbom:runs-at-boot"] == ["true"]
    assert ssh["startup-sbom:network-exposed"] == ["true"]
    assert ssh["startup-sbom:triggers"] == ["boot systemd:ssh.service (network)"]
    assert ssh["startup-sbom:reachability"] == ["network_service"]
    assert ssh["bsi:component:executable"] == ["executable"]
    assert ssh["syft:package:type"] == ["deb"]  # the input's own properties stay
    assert "pkg:deb/debian/openssh-server" in ssh["startup-sbom:package:id"][0]

    tz = _props(by_name["tzdata"])
    assert tz["startup-sbom:runs-at-boot"] == ["false"]
    assert "startup-sbom:triggers" not in tz

    ghost = _props(by_name["ghost"])
    assert ghost["startup-sbom:observed"] == ["false"]
    assert ghost["startup-sbom:join"] == ["only-in-input"]
    assert "startup-sbom:runs-at-boot" not in ghost  # no verdict on what was not seen

    f = _props(by_name["/usr/bin/bash"])
    assert f["startup-sbom:observed"] == ["false"]
    assert [h["alg"] for h in by_name["/usr/bin/bash"]["hashes"]] == ["SHA-1", "SHA-256"]

    zlib = out[ZLIB]
    assert _props(zlib)["startup-sbom:join"] == ["only-in-scan"]
    assert _props(zlib)["startup-sbom:observed"] == ["true"]

    os_comp = out["os:debian@12"]
    assert _props(os_comp)["startup-sbom:join:method"] == ["os"]

    deps = {d["ref"]: set(d.get("dependsOn", [])) for d in doc["dependencies"]}
    ssh_ref = by_name["openssh-server"]["bom-ref"]
    assert ssh_ref in deps["svc:systemd:ssh.service"]  # our service edge, input's ref
    bash_ref = by_name["bash"]["bom-ref"]
    assert "6ac9c6b2b0d5f2f8" in deps[bash_ref]  # the input's own edges are kept
    root = doc["metadata"]["component"]
    assert root["bom-ref"] == "af63bd4c8601b7f1"  # the input's subject stays the root
    assert ZLIB in deps[root["bom-ref"]]
    assert _props(root)["startup-sbom:target:kind"] == ["dir"]
    assert doc["services"][0]["name"] == "ssh.service"


def test_trivy_join(report: Report) -> None:
    doc = _enrich(report, "trivy-cyclonedx.json")
    out = _all(doc)
    tz = _props(out["0c3e7f1a-8a4d-4c55-a2a3-5b0e9d7c6f10"])
    assert tz["startup-sbom:join:method"] == ["name-version-type"]  # no purl, Trivy PkgType
    ssh = _props(
        out["pkg:deb/debian/openssh-server@9.2p1-2%2Bdeb12u3?arch=amd64&distro=debian-12.5&epoch=1"]
    )
    assert ssh["startup-sbom:join:method"] == ["purl"]  # epoch qualifier vs epoch in version
    assert _props(out["b7a4c8a5-0d7f-4b1d-9a0f-6b4f6a1c2d3e"])["startup-sbom:join"] == [
        "matched"
    ]  # "debian 12.5" is the scanned Debian 12
    assert [v["id"] for v in doc["vulnerabilities"]] == ["CVE-2026-0001"]  # input's kept
    trivy = next(t for t in doc["metadata"]["tools"]["components"] if t["name"] == "trivy")
    assert trivy["group"] == "aquasecurity"
    assert doc["metadata"]["component"]["type"] == "container"


def test_spdx_join(report: Report) -> None:
    doc = _enrich(report, "syft-spdx.json")
    out = _all(doc)
    tz = _props(out["SPDXRef-Package-deb-tzdata-33cc"])
    assert tz["startup-sbom:join:method"] == ["name-version"]  # no purl, no type
    deps = {d["ref"]: set(d.get("dependsOn", [])) for d in doc["dependencies"]}
    assert deps["SPDXRef-Package-deb-openssh-server-0d6a7c0b6dfa5a91"] >= {
        "SPDXRef-Package-deb-libc6-11aa"
    }


def test_legacy_tools_are_converted(report: Report, fixture_doc: Doc) -> None:
    old = fixture_doc("trivy-cyclonedx.json")
    old["specVersion"] = "1.4"
    old["metadata"]["tools"] = [{"vendor": "aquasecurity", "name": "trivy", "version": "0.50.0"}]
    doc = _enrich(report, old)
    tools = {
        (t.get("group"), t["name"], t.get("version"))
        for t in doc["metadata"]["tools"]["components"]
    }
    assert ("aquasecurity", "trivy", "0.50.0") in tools


# --------------------------------------------------------------------------- edge cases
def test_rendering_is_deterministic_and_leaves_the_input_untouched(report: Report) -> None:
    enrichment = Enrichment.load(FIXTURES / "syft-cyclonedx.json")
    before = {
        str(c.bom_ref): sorted(p.name for p in c.properties)
        for c in enrichment.source.bom.components
    }
    opts = RenderOptions(overlay=enrichment)
    first, second = render(report, "cyclonedx", opts), render(report, "cyclonedx", opts)
    assert first == second
    after = {
        str(c.bom_ref): sorted(p.name for p in c.properties)
        for c in enrichment.source.bom.components
    }
    assert before == after


def test_enriching_an_enriched_sbom_replaces_stale_properties(report: Report) -> None:
    once = _enrich(report, "syft-cyclonedx.json")
    twice = _enrich(report, once)
    assert set(_all(twice)) == set(_all(once))
    for comp in _all(twice).values():
        for name, values in _props(comp).items():
            if name in ("startup-sbom:observed", "startup-sbom:join", "startup-sbom:runs-at-boot"):
                assert len(values) == 1, (comp["bom-ref"], name, values)
    names = [t["name"] for t in twice["metadata"]["tools"]["components"]]
    assert names.count("startup-sbom") == 1
    meta = _props(twice["metadata"])
    assert len(meta["startup-sbom:scanId"]) == 1


def test_colliding_refs_are_renamed(report: Report, fixture_doc: Doc) -> None:
    doc = fixture_doc("syft-cyclonedx.json")
    doc["components"].append(
        {"bom-ref": "svc:systemd:ssh.service", "type": "library", "name": "squatter"}
    )
    doc["components"].append({"bom-ref": ZLIB, "type": "library", "name": "zlib-ish"})
    out = _enrich(report, doc)
    comps = _all(out)
    assert comps["svc:systemd:ssh.service"]["name"] == "squatter"
    assert comps[ZLIB]["name"] == "zlib-ish"
    assert any(r.startswith(f"{ZLIB}~startup-sbom") for r in comps)
    assert out["services"][0]["bom-ref"].startswith("svc:systemd:ssh.service~startup-sbom")


def test_input_without_root_keeps_ours(report: Report, fixture_doc: Doc) -> None:
    doc = fixture_doc("syft-cyclonedx.json")
    del doc["metadata"]["component"]
    out = _enrich(report, doc)
    root = out["metadata"]["component"]
    assert root["type"] == "operating-system"
    assert root["bom-ref"] == "os:debian@12~startup-sbom2"  # Syft used our OS ref too
    assert _props(_all(out)["os:debian@12"])["startup-sbom:join"] == ["matched"]


def test_dangling_dependencies_are_dropped_and_counted(report: Report, fixture_doc: Doc) -> None:
    doc = fixture_doc("syft-cyclonedx.json")
    doc["dependencies"].append({"ref": "nowhere", "dependsOn": ["also-nowhere", "elsewhere"]})
    out = _enrich(report, doc)
    assert "nowhere" not in {d["ref"] for d in out["dependencies"]}
    assert _props(out["metadata"])["startup-sbom:enrich:dropped-dependencies"] == ["2"]


def test_unrelated_sbom_warns(report: Report) -> None:
    unrelated = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"type": "library", "name": "leftpad", "purl": "pkg:npm/leftpad@1.0.0"}],
    }
    enrichment = _load(unrelated)
    summary = enrichment.attach(report)
    assert summary.matched == 0
    assert any("no component of the input SBOM" in w for w in report.warnings)


def test_empty_input_keeps_the_whole_scan(report: Report) -> None:
    doc = _enrich(report, {"bomFormat": "CycloneDX", "specVersion": "1.6"})
    joins = {_props(c)["startup-sbom:join"][0] for c in doc["components"]}
    assert joins == {"only-in-scan"}
    assert len(doc["components"]) == len(report.packages)
    assert not report.warnings or not any("no component" in w for w in report.warnings)


def test_input_vulnerability_duplicates_are_not_repeated() -> None:
    report = build_report()
    ref = "trivy-ref-ssh"
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.UUID(int=7)}",
        "components": [{"bom-ref": ref, "type": "library", "name": "openssh-server", "purl": SSHD}],
        "vulnerabilities": [
            {"bom-ref": "v1", "id": "CVE-2024-6387", "affects": [{"ref": ref}]},
            {"bom-ref": "v2", "id": "CVE-2099-0001", "affects": [{"ref": ref}]},
        ],
    }
    out = _enrich(report, doc)
    ids = [v["id"] for v in out["vulnerabilities"]]
    assert ids.count("CVE-2024-6387") == 1  # ours, pointing at the input's component
    assert "CVE-2099-0001" in ids
    ours = next(v for v in out["vulnerabilities"] if v["id"] == "CVE-2024-6387")
    assert ours["affects"][0]["ref"] == ref

    enrichment = _load(doc)
    vex = json.loads(render(report, "cdx-vex", RenderOptions(overlay=enrichment)))
    target = next(v for v in vex["vulnerabilities"] if v["id"] == "CVE-2024-6387")
    serial = scan_uuid(report, "enrich")
    assert target["affects"][0]["ref"] == f"urn:cdx:{serial}/1#{ref}"
    assert _props(vex["metadata"])["startup-sbom:sbomSerialNumber"] == [serial.urn]


def test_insights_carry_ssvc_and_chains() -> None:
    report = build_report()
    props: dict[str, list[str]] = {}
    for p in ComponentInsights(report).properties(SSHD):
        props.setdefault(p.name, []).append(p.value)
    threats = [t for t in report.threats if t.package == SSHD]
    decisions = {t.ssvc.decision for t in threats if t.ssvc is not None}
    strongest = max(decisions, key=list(SSVCDecision).index)
    assert props["startup-sbom:ssvc"] == [strongest.value]
    assert strongest is SSVCDecision.ACT  # sshd carries the synthetic report's Act threat
    chain_ids = sorted(
        c.id
        for c in report.attack_chains
        if any(s.threat in {t.id for t in threats} for s in c.steps)
    )
    assert props.get("startup-sbom:chain-ids", []) == chain_ids
    assert chain_ids  # the synthetic report chains through sshd
    assert ComponentInsights(report).properties("pkg:generic/unknown@1")[0].value == "false"


def test_container_target_with_input_root(container_report: Report) -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "img", "type": "container", "name": "nginx"}},
        "components": [
            {"bom-ref": "os-in", "type": "operating-system", "name": "debian", "version": "12"},
            {"bom-ref": "ssh-in", "type": "library", "name": "openssh-server", "purl": SSHD},
        ],
    }
    out = _enrich(container_report, doc)
    assert out["metadata"]["component"]["bom-ref"] == "img"
    assert _props(out["metadata"]["component"])["startup-sbom:container:kind"]
    oses = [c for c in out["components"] if c["type"] == "operating-system"]
    assert [c["bom-ref"] for c in oses] == ["os-in"]  # ours replaced by the input's
    deps = {d["ref"]: set(d.get("dependsOn", [])) for d in out["dependencies"]}
    assert "os-in" in deps["img"]
    assert "ssh-in" in deps["os-in"]
    assert out["metadata"]["lifecycles"] == [{"phase": "post-build"}]  # a dir: target


@pytest.fixture
def container_report() -> Report:
    return build_report(container=True)


# --------------------------------------------------------------------------- CLI
runner = CliRunner()


def test_cli_enrich_writes_cyclonedx_by_default(rootfs: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app,
        [
            "enrich",
            "--sbom",
            str(FIXTURES / "syft-cyclonedx.json"),
            f"dir:{rootfs}",
            *BASE,
            "-o",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (
        "enrich: 7 matched, 2 only in the input SBOM (1 file), 1 only in the scan" in result.output
    )
    doc = json.loads((out / "sbom.cdx.json").read_text())
    assert doc["metadata"]["component"]["bom-ref"] == "af63bd4c8601b7f1"
    _valid((out / "sbom.cdx.json").read_text(), "1.6")


def test_cli_scan_sbom_with_several_formats(rootfs: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app,
        [
            "scan", f"dir:{rootfs}", *BASE, "--sbom", str(FIXTURES / "trivy-cyclonedx.json"),
            "-f", "json", "-f", "cyclonedx", "-f", "cdx-vex", "--cdx-spec", "1.7",
            "-o", str(out), "-q",
        ],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert result.output == ""  # quiet
    sbom = json.loads((out / "sbom.cdx.json").read_text())
    assert sbom["specVersion"] == "1.7"
    vex = json.loads((out / "vex.cdx.json").read_text())
    assert _props(vex["metadata"])["startup-sbom:sbomSerialNumber"] == [sbom["serialNumber"]]
    native = json.loads((out / "report.json").read_text())
    assert native["metadata"]["scan_id"]  # the native report is unchanged by enrich


def test_cli_enrich_to_stdout(rootfs: Path) -> None:
    result = runner.invoke(
        cli.app,
        [
            "enrich",
            "--sbom",
            str(FIXTURES / "spdx3-sample.json"),
            f"dir:{rootfs}",
            *BASE,
            "-o",
            "-",
            "-q",
        ],
    )
    assert result.exit_code == 0, result.output
    doc = json.loads(result.stdout)
    assert doc["metadata"]["component"]["bom-ref"] == "https://example.test/spdx/pkg/rootfs"


def _main(monkeypatch: pytest.MonkeyPatch, *args: str) -> int:
    monkeypatch.setattr(sys, "argv", ["startup-sbom", *args])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    return int(exc.value.code or 0)


def test_cli_enrich_requires_sbom(
    rootfs: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _main(monkeypatch, "enrich", f"dir:{rootfs}", *BASE) == 2
    assert "--sbom" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"not json", "not valid JSON"),
        (b'{"bomFormat": "CycloneDX", "specVersion": "1.2"}', "not supported"),
        (BAD_PURL_SPDX, ""),
    ],
)
def test_cli_bad_sbom_is_a_usage_error(
    rootfs: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    content: bytes,
    message: str,
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(content)
    code = _main(
        monkeypatch, "enrich", "--sbom", str(bad), f"dir:{rootfs}", *BASE, "-o", str(tmp_path / "o")
    )
    if message:
        assert code == 2
        assert message in capsys.readouterr().err
    else:  # an invalid purl is dropped, not fatal
        assert code == 0
        assert (tmp_path / "o" / "sbom.cdx.json").is_file()


def test_cli_missing_sbom_file(
    rootfs: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (
        _main(monkeypatch, "enrich", "--sbom", str(tmp_path / "nope.json"), f"dir:{rootfs}", *BASE)
        == 2
    )
    assert _main(monkeypatch, "enrich", "--sbom", str(tmp_path), f"dir:{rootfs}", *BASE) == 2


def test_cli_rematch_with_sbom_matches_enrich(rootfs: Path, tmp_path: Path) -> None:
    """The overlay is render-time, so a rematch enriches exactly like a scan."""
    sbom = str(FIXTURES / "syft-cyclonedx.json")
    first = tmp_path / "scan"
    args = ["enrich", "--sbom", sbom, f"dir:{rootfs}", *BASE, "-f", "json", "-f", "cyclonedx"]
    result = runner.invoke(cli.app, [*args, "-o", str(first)])
    assert result.exit_code == 0, result.output
    again = tmp_path / "rematch"
    rematch_base = [a for a in BASE if a != "--no-live"]
    result = runner.invoke(
        cli.app,
        ["rematch", str(first / "report.json"), "--sbom", sbom, *rematch_base, "-o", str(again)],
    )
    assert result.exit_code == 0, result.output
    assert (
        "enrich: 7 matched, 2 only in the input SBOM (1 file), 1 only in the scan" in result.output
    )
    assert not (again / "report.json").exists()  # --sbom defaults to -f cyclonedx
    text = (again / "sbom.cdx.json").read_text()
    _valid(text, "1.6")
    scanned = json.loads((first / "sbom.cdx.json").read_text())
    rematched = json.loads(text)
    for key in ("components", "dependencies", "vulnerabilities"):
        assert rematched.get(key) == scanned.get(key), key
