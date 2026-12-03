"""Purl normalisation and the join of input components to scanned packages."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from cyclonedx.model import Property
from cyclonedx.model.component import Component, ComponentType
from packageurl import PackageURL

from startup_sbom.enrich.join import (
    NAME_VERSION,
    NAME_VERSION_TYPE,
    PURL,
    PURL_NOARCH,
    PackageKey,
    SbomJoin,
    os_matches,
)
from startup_sbom.models import OSInfo, Package, PackageType, Report, ScanMetadata, TargetInfo


def _report(*packages: Package, os_id: str = "debian", version_id: str | None = "12") -> Report:
    return Report(
        metadata=ScanMetadata(
            tool_version="test",
            scan_id="join-test",
            started=datetime(2026, 1, 1, tzinfo=UTC),
            target=TargetInfo(kind="dir", reference="dir:/x"),
        ),
        os=OSInfo(id=os_id, version_id=version_id),
        packages=list(packages),
    )


def _pkg(purl: str, ptype: PackageType = PackageType.DEB, **kw: object) -> Package:
    p = PackageURL.from_string(purl)
    fields: dict[str, object] = {
        "id": purl,
        "type": ptype,
        "name": p.name,
        "version": p.version or "",
        "purl": purl,
    }
    fields.update(kw)
    return Package.model_validate(fields)


def _comp(
    purl: str | None = None,
    *,
    name: str = "x",
    version: str | None = "1",
    ctype: ComponentType = ComponentType.LIBRARY,
    props: dict[str, str] | None = None,
) -> Component:
    return Component(
        type=ctype,
        name=name,
        version=version,
        purl=PackageURL.from_string(purl) if purl else None,
        properties=[Property(name=k, value=v) for k, v in (props or {}).items()],
    )


SSH_SYFT = "pkg:deb/debian/openssh-server@1:9.2p1-2%2Bdeb12u3?arch=amd64&distro=debian-12"
SSH_TRIVY = "pkg:deb/debian/openssh-server@9.2p1-2%2Bdeb12u3?arch=amd64&distro=debian-12.5&epoch=1"
LIBC64 = "pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12"
LIBC32 = "pkg:deb/debian/libc6@2.36-9?arch=i386&distro=debian-12"


# --------------------------------------------------------------------------- keys
def test_epoch_in_version_and_in_qualifier_are_the_same_key() -> None:
    assert PackageKey.from_purl(SSH_SYFT) == PackageKey.from_purl(SSH_TRIVY)


def test_zero_epoch_is_no_epoch() -> None:
    a = PackageKey.from_purl("pkg:rpm/redhat/bash@5.1-6.el9?arch=x86_64&epoch=0")
    b = PackageKey.from_purl("pkg:rpm/redhat/bash@0:5.1-6.el9?arch=x86_64")
    c = PackageKey.from_purl("pkg:rpm/redhat/bash@5.1-6.el9?arch=x86_64")
    assert a == b == c


def test_distro_and_other_qualifiers_are_ignored() -> None:
    a = PackageKey.from_purl("pkg:deb/debian/x@1?arch=amd64&distro=debian-12&upstream=y%401")
    b = PackageKey.from_purl("pkg:deb/debian/x@1?distro=debian-12.5&arch=AMD64#sub/path")
    assert a == b


def test_case_and_pypi_separators_are_normalised() -> None:
    assert PackageKey.from_purl("pkg:pypi/Typing_Extensions@4.0") == PackageKey.from_purl(
        "pkg:pypi/typing.extensions@4.0"
    )
    assert PackageKey.from_purl("pkg:DEB/Debian/Bash@5") == PackageKey.from_purl(
        "pkg:deb/debian/bash@5"
    )


@pytest.mark.parametrize("arch", ["all", "noarch", "any", "", None])
def test_archless_values_mean_no_arch(arch: str | None) -> None:
    assert PackageKey.build("deb", "tzdata", "1", arch=arch).arch == ""


@pytest.mark.parametrize("bad", [None, "", "not a purl", "pkg:", "pkg:/x@1"])
def test_bad_purls_have_no_key(bad: str | None) -> None:
    assert PackageKey.from_purl(bad) is None


# --------------------------------------------------------------------------- join
def test_join_methods_in_order() -> None:
    report = _report(
        _pkg(SSH_SYFT, arch="amd64"),
        _pkg("pkg:deb/debian/tzdata@2024a?arch=all&distro=debian-12"),
        _pkg("pkg:deb/debian/kali-tool@1.0?arch=amd64&distro=debian-12"),
        _pkg("pkg:pypi/requests@2.28.1", PackageType.PYPI),
    )
    join = SbomJoin(report)
    comps = [
        _comp(SSH_TRIVY),  # epoch qualifier, other distro
        _comp("pkg:deb/debian/tzdata@2024a?arch=amd64"),  # one side has no arch
        _comp("pkg:deb/kali/kali-tool@1.0?arch=amd64"),  # derivative namespace
        _comp(None, name="requests", version="2.28.1", props={"syft:package:type": "python"}),
        _comp(None, name="requests", version="2.28.1"),  # no type: unique name+version
        _comp("pkg:deb/debian/missing@1"),
        _comp(None, name="ghost", version="1"),
        _comp(None, name="noversion", version=None),
    ]
    result = join.match(comps)
    methods = {i: m.method for i, m in result.matches.items()}
    assert methods == {
        0: PURL,
        1: PURL_NOARCH,
        2: NAME_VERSION_TYPE,
        3: NAME_VERSION_TYPE,
        4: NAME_VERSION,
    }
    s = result.summary
    assert (s.input_components, s.matched, s.only_in_input) == (8, 5, 3)
    assert result.only_in_scan == []
    assert s.by_method == {PURL: 1, PURL_NOARCH: 1, NAME_VERSION_TYPE: 2, NAME_VERSION: 1}


def test_multi_arch_twins_join_to_their_own_arch() -> None:
    report = _report(_pkg(LIBC64, arch="amd64"), _pkg(LIBC32, arch="i386"))
    result = SbomJoin(report).match(
        [_comp(LIBC32), _comp(LIBC64), _comp("pkg:deb/debian/libc6@2.36-9")]
    )
    assert result.matches[0].package == LIBC32
    assert result.matches[1].package == LIBC64
    assert result.matches[2].package == LIBC64  # archless input: first by id, deterministic
    assert result.only_in_scan == []


def test_conflicting_arches_never_match() -> None:
    report = _report(_pkg(LIBC64, arch="amd64"))
    result = SbomJoin(report).match([_comp("pkg:deb/debian/libc6@2.36-9?arch=arm64")])
    assert result.matches == {}
    assert result.only_in_scan == [LIBC64]


def test_ambiguous_name_version_is_not_guessed() -> None:
    report = _report(
        _pkg("pkg:npm/left-pad@1.0.0", PackageType.NPM),
        _pkg("pkg:pypi/left-pad@1.0.0", PackageType.PYPI),
    )
    result = SbomJoin(report).match([_comp(None, name="left-pad", version="1.0.0")])
    assert result.matches == {}


def test_different_versions_and_types_do_not_match() -> None:
    report = _report(_pkg("pkg:deb/debian/bash@5.2-1", arch=None))
    result = SbomJoin(report).match(
        [
            _comp("pkg:deb/debian/bash@5.2-2"),
            _comp("pkg:rpm/debian/bash@5.2-1"),
            _comp("pkg:deb/debian/bash"),
        ]
    )
    assert result.matches == {}


def test_files_are_never_joined_and_counted_apart() -> None:
    report = _report(_pkg("pkg:deb/debian/bash@5"))
    result = SbomJoin(report).match(
        [_comp(None, name="bash", version="5", ctype=ComponentType.FILE)]
    )
    assert result.matches == {}
    assert result.summary.only_in_input_files == 1
    assert "1 file)" in result.summary.text()


def test_os_component_joins_by_name_and_version_prefix() -> None:
    report = _report()
    os_comp = _comp(None, name="Debian", version="12.5", ctype=ComponentType.OPERATING_SYSTEM)
    other = _comp(None, name="alpine", version="3.20", ctype=ComponentType.OPERATING_SYSTEM)
    result = SbomJoin(report).match([os_comp, other])
    assert result.os_components == {0}
    assert result.summary.os_matched
    assert result.summary.only_in_input == 1


@pytest.mark.parametrize(
    ("os_id", "version_id", "name", "version", "expected"),
    [
        ("debian", "12", "debian", "12", True),
        ("debian", "12", "debian", "12.5", True),
        ("debian", "12.5", "debian", "12", True),
        ("debian", "12", "debian", "120", False),
        ("debian", "12", "debian", None, True),
        ("debian", None, "debian", "12", True),
        ("debian", "12", "ubuntu", "12", False),
        ("unknown", None, "unknown", None, False),
        ("debian", "12", None, "12", False),
    ],
)
def test_os_matches(
    os_id: str, version_id: str | None, name: str | None, version: str | None, expected: bool
) -> None:
    assert os_matches(OSInfo(id=os_id, version_id=version_id), name, version) is expected


def test_summary_text_and_empty_inputs() -> None:
    result = SbomJoin(_report()).match([])
    assert result.summary.text() == "0 matched, 0 only in the input SBOM, 0 only in the scan"
    result = SbomJoin(_report(_pkg("pkg:deb/debian/a@1"))).match([])
    assert result.only_in_scan == ["pkg:deb/debian/a@1"]


def test_package_without_purl_is_keyed_from_fields() -> None:
    pkg = Package(
        id="local:thing", type=PackageType.DEB, name="Thing", version="2", epoch=1, arch="amd64"
    )
    result = SbomJoin(_report(pkg)).match([_comp("pkg:deb/debian/thing@1:2?arch=amd64")])
    assert result.matches[0].package == "local:thing"
    assert result.matches[0].method == NAME_VERSION_TYPE  # no namespace on the scan side


def test_duplicate_package_ids_are_indexed_once() -> None:
    a = _pkg("pkg:deb/debian/a@1")
    result = SbomJoin(_report(a, a.model_copy())).match([_comp("pkg:deb/debian/a@1")])
    assert result.only_in_scan == []
    assert result.summary.matched == 1
