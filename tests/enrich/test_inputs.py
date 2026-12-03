"""Reading input SBOMs: format detection, translation and hostile/broken input."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from enrichdata import FIXTURES

from startup_sbom.enrich import inputs as inputs_mod
from startup_sbom.enrich.inputs import (
    INPUT_REF_PREFIX,
    INVALID_PURL_PROP,
    parse_sbom,
    read_sbom,
    tool_name_version,
    walk_components,
)
from startup_sbom.errors import InputError, TargetError

Doc = Callable[[str], dict[str, Any]]


def _parse(doc: object) -> inputs_mod.InputSbom:
    return parse_sbom(json.dumps(doc).encode())


def _refs(sbom: inputs_mod.InputSbom) -> set[str]:
    return {str(c.bom_ref) for c in walk_components(sbom.bom)}


# --------------------------------------------------------------------------- good paths
@pytest.mark.parametrize(
    ("name", "label", "identity"),
    [
        ("syft-cyclonedx.json", "CycloneDX 1.6", "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"),
        ("trivy-cyclonedx.json", "CycloneDX 1.5", "urn:uuid:9f4d1c4e-1f30-4d67-9b4f-2f2a8a1d6c01"),
        (
            "syft-spdx.json",
            "SPDX 2.3",
            "https://anchore.com/syft/dir/rootfs-5b0d9c1e-7c34-4e0e-8f5f-0a1d2c3b4a59",
        ),
        ("spdx3-sample.json", "SPDX 3.0.1", "https://example.test/spdx/doc/rootfs-1"),
    ],
)
def test_fixtures_are_detected_by_content(name: str, label: str, identity: str) -> None:
    sbom = read_sbom(FIXTURES / name)
    assert sbom.label == label
    assert sbom.identity == identity
    assert sbom.name == name
    assert len(sbom.sha256) == 64
    assert len(sbom.sha512) == 128


def test_detection_ignores_the_file_name(tmp_path: Path) -> None:
    misleading = tmp_path / "sbom.spdx.json"
    misleading.write_bytes((FIXTURES / "trivy-cyclonedx.json").read_bytes())
    assert read_sbom(misleading).format == "CycloneDX"


@pytest.mark.parametrize("spec", ["1.4", "1.5", "1.6", "1.7"])
def test_every_supported_cyclonedx_version_reads(fixture_doc: Doc, spec: str) -> None:
    doc = fixture_doc("syft-cyclonedx.json")
    doc["specVersion"] = spec
    if spec == "1.4":  # 1.4 only has the legacy tools array
        doc["metadata"]["tools"] = [{"vendor": "anchore", "name": "syft", "version": "1.18.1"}]
    sbom = _parse(doc)
    assert sbom.spec_version == spec
    assert len(list(walk_components(sbom.bom))) == len(doc["components"])


def test_cyclonedx_keeps_every_component_and_dependency(fixture_doc: Doc) -> None:
    doc = fixture_doc("syft-cyclonedx.json")
    sbom = _parse(doc)
    assert _refs(sbom) == {c["bom-ref"] for c in doc["components"]}
    assert str(sbom.bom.metadata.component.bom_ref) == "af63bd4c8601b7f1"
    deps = {str(d.ref): {str(x.ref) for x in d.dependencies} for d in sbom.bom.dependencies}
    assert "6ac9c6b2b0d5f2f8" in deps[doc["dependencies"][1]["ref"]]


def test_spdx2_translation(fixture_doc: Doc) -> None:
    sbom = read_sbom(FIXTURES / "syft-spdx.json")
    bom = sbom.bom
    root = bom.metadata.component
    assert root is not None
    assert str(root.bom_ref) == "SPDXRef-DocumentRoot-Directory-rootfs"  # DESCRIBES
    comps = {str(c.bom_ref): c for c in walk_components(bom)}
    bash = comps["SPDXRef-Package-deb-bash-8b1ecb2d4c1b5c2e"]
    assert str(bash.purl) == "pkg:deb/debian/bash@5.2.15-2?arch=amd64&distro=debian-12"
    assert bash.cpe == "cpe:2.3:a:bash:bash:5.2.15-2:*:*:*:*:*:*:*"
    assert bash.supplier is not None
    assert bash.supplier.name == "Matthias Klose"
    assert [str(x.value) for x in bash.licenses] == ["GPL-3.0-only"]
    ssh = comps["SPDXRef-Package-deb-openssh-server-0d6a7c0b6dfa5a91"]
    assert [str(x.value) for x in ssh.licenses] == ["BSD-2-Clause"]  # concluded fallback
    libc = comps["SPDXRef-Package-deb-libc6-11aa"]
    assert [h.alg.value for h in libc.hashes] == ["SHA-256"]  # the non-hex SHA1 dropped
    tz = comps["SPDXRef-Package-deb-tzdata-33cc"]
    assert tz.purl is None
    f = comps["SPDXRef-File-usr-bin-bash-6ac9c6b2b0d5f2f8"]
    assert f.type.value == "file"
    deps = {str(d.ref): {str(x.ref) for x in d.dependencies} for d in bom.dependencies}
    assert deps["SPDXRef-Package-deb-openssh-server-0d6a7c0b6dfa5a91"] == {
        "SPDXRef-Package-deb-libc6-11aa"
    }  # DEPENDENCY_OF is reversed
    assert deps["SPDXRef-Package-deb-bash-8b1ecb2d4c1b5c2e"] == {
        "SPDXRef-File-usr-bin-bash-6ac9c6b2b0d5f2f8"
    }  # the edge to a missing element is dropped; CONTAINS is not a dependency
    tools = [(t.name, t.version) for t in bom.metadata.tools.components]
    assert tools == [("syft", "1.18.1")]


def test_spdx3_translation() -> None:
    bom = read_sbom(FIXTURES / "spdx3-sample.json").bom
    assert bom.metadata.component is not None
    assert bom.metadata.component.type.value == "container"
    comps = {str(c.bom_ref): c for c in walk_components(bom)}
    bash = comps["https://example.test/spdx/pkg/bash"]
    assert bash.type.value == "application"
    assert bash.supplier is not None
    assert bash.supplier.name == "Debian Project"
    assert [str(x.value) for x in bash.licenses] == ["GPL-3.0-or-later"]
    assert [h.alg.value for h in bash.hashes] == ["SHA-512"]
    ssh = comps["https://example.test/spdx/pkg/openssh-server"]
    assert str(ssh.purl).startswith("pkg:deb/debian/openssh-server@9.2p1")  # externalIdentifier
    deps = {str(d.ref): {str(x.ref) for x in d.dependencies} for d in bom.dependencies}
    assert deps["https://example.test/spdx/pkg/openssh-server"] == {
        "https://example.test/spdx/pkg/bash"
    }
    assert [(t.name, t.version) for t in bom.metadata.tools.components] == [("sbom-gen", "2.4.0")]


def test_spdx3_version_from_context_when_creation_info_lacks_it(fixture_doc: Doc) -> None:
    doc = fixture_doc("spdx3-sample.json")
    doc["@graph"] = [el for el in doc["@graph"] if el.get("type") != "CreationInfo"]
    assert _parse(doc).spec_version == "3.0.1"


def test_spdx22_is_accepted(fixture_doc: Doc) -> None:
    doc = fixture_doc("syft-spdx.json")
    doc["spdxVersion"] = "SPDX-2.2"
    assert _parse(doc).label == "SPDX 2.2"


def test_missing_refs_get_deterministic_ones() -> None:
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"tools": {"components": [{"type": "application", "name": "x"}]}},
        "components": [
            {"type": "library", "name": "a", "version": "1"},
            {
                "type": "library",
                "name": "b",
                "version": "1",
                "components": [{"type": "library", "name": "c", "version": "1"}],
            },
        ],
    }
    first, second = _parse(doc), _parse(doc)
    assert _refs(first) == _refs(second)
    assert all(r.startswith(INPUT_REF_PREFIX) for r in _refs(first))
    assert len(_refs(first)) == 3  # nested components are walked too
    assert str(next(iter(first.bom.metadata.tools.components)).bom_ref).startswith(INPUT_REF_PREFIX)


def test_tool_name_version() -> None:
    assert tool_name_version("syft-1.18.1") == ("syft", "1.18.1")
    assert tool_name_version("trivy v0.58.1") == ("trivy", "0.58.1")
    assert tool_name_version("cdxgen@10.0.0") == ("cdxgen", "10.0.0")
    assert tool_name_version("my-tool") == ("my-tool", None)
    assert tool_name_version("  ") == ("", None)


# --------------------------------------------------------------------------- bad input
@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (b"", "not valid JSON"),
        (b"{not json", "not valid JSON"),
        (b"\xff\xfe\x00garbage", "not UTF-8"),
        (b"[1, 2, 3]", "must be a JSON object"),
        (b'"CycloneDX"', "must be a JSON object"),
        (b"null", "must be a JSON object"),
        (b'{"hello": "world"}', "neither CycloneDX"),
        (b'{"bomFormat": "SPDX"}', "neither CycloneDX"),
        (b'{"bomFormat": "CycloneDX", "specVersion": "1.3"}', "CycloneDX 1.3 is not supported"),
        (b'{"bomFormat": "CycloneDX", "specVersion": "2.0"}', "not supported"),
        (b'{"bomFormat": "CycloneDX"}', "(no specVersion)"),
        (b'{"spdxVersion": "SPDX-2.1"}', "SPDX-2.1 is not supported"),
        (
            b'{"@context": "https://spdx.org/rdf/3.9/x", "@graph": []}',
            "is not supported",
        ),
    ],
)
def test_unreadable_documents_raise_input_error(raw: bytes, message: str) -> None:
    with pytest.raises(InputError, match=message):
        parse_sbom(raw)


def test_input_error_is_a_usage_error() -> None:
    assert issubclass(InputError, TargetError)  # exit code 2 in the CLI


def test_structurally_broken_cyclonedx_is_refused() -> None:
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "nonsense"}]}
    with pytest.raises(InputError, match="could not be parsed as CycloneDX"):
        _parse(doc)


def test_deeply_nested_json_is_refused() -> None:
    raw = b"[" * 200_000 + b"]" * 200_000
    with pytest.raises(InputError):
        parse_sbom(raw)


def test_invalid_purl_and_hash_are_dropped_not_fatal(fixture_doc: Doc) -> None:
    doc = fixture_doc("syft-cyclonedx.json")
    doc["components"][0]["purl"] = "this is not a purl"
    doc["components"][0]["hashes"] = [
        {"alg": "SHA-256", "content": "xyz"},
        {"alg": "SHA-1", "content": "a" * 40},
        "garbage",
    ]
    sbom = _parse(doc)
    bash = next(c for c in walk_components(sbom.bom) if c.name == "bash")
    assert bash.purl is None
    assert [h.content for h in bash.hashes] == ["a" * 40]
    props = {p.name: p.value for p in bash.properties}
    assert props[INVALID_PURL_PROP] == "this is not a purl"


def test_hostile_strings_survive_parsing(fixture_doc: Doc) -> None:
    doc = fixture_doc("syft-cyclonedx.json")
    doc["components"][0]["name"] = "<script>alert(1)</script>\u202e\x00"
    doc["components"][0]["description"] = "x" * 100_000
    sbom = _parse(doc)
    assert any("<script>" in (c.name or "") for c in walk_components(sbom.bom))


def test_spdx_with_wrong_shapes_degrades(fixture_doc: Doc) -> None:
    doc = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            "not-a-dict",
            {"SPDXID": "SPDXRef-a", "name": "a", "versionInfo": 7, "externalRefs": "x"},
            {"name": "no-id"},
            {"SPDXID": "SPDXRef-b", "name": "", "checksums": [{"algorithm": "BOGUS"}]},
        ],
        "files": {"not": "a list"},
        "relationships": [None, {"relationshipType": "DEPENDS_ON"}],
        "creationInfo": {"creators": ["Tool: ", "Person: someone", 5]},
    }
    sbom = _parse(doc)
    names = sorted(c.name for c in walk_components(sbom.bom))
    assert names == ["SPDXRef-b", "a"]  # a nameless package is named by its id
    assert sbom.identity is None
    assert sbom.bom.dependencies == set() or not list(sbom.bom.dependencies)


def test_empty_documents_are_fine() -> None:
    assert list(walk_components(_parse({"bomFormat": "CycloneDX", "specVersion": "1.6"}).bom)) == []
    assert list(walk_components(_parse({"spdxVersion": "SPDX-2.3"}).bom)) == []
    spdx3 = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}
    assert _parse(spdx3).spec_version == "3.0.1"


def test_read_refuses_directories_missing_files_and_huge_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(InputError, match="not a regular file"):
        read_sbom(tmp_path)
    with pytest.raises(InputError, match="not a regular file"):
        read_sbom(tmp_path / "missing.json")
    big = tmp_path / "big.json"
    big.write_bytes(b"{}" + b" " * 100)
    monkeypatch.setattr(inputs_mod, "MAX_INPUT_BYTES", 10)
    with pytest.raises(InputError, match="limit"):
        read_sbom(big)
    with pytest.raises(InputError, match="larger than"):
        parse_sbom(b" " * 11)


def test_bom_copies_are_independent() -> None:
    sbom = read_sbom(FIXTURES / "syft-cyclonedx.json")
    copy = sbom.copy_bom()
    next(iter(copy.components)).name = "changed"
    assert "changed" not in {c.name for c in sbom.bom.components}
