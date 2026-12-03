"""VEX ingest: document readers, purl/platform matching, precedence rules, vendor feeds.

Nothing here opens a socket: vendor feeds are served from ``data/vex`` through the
mock transport, and the Red Hat documents are synthetic files shaped like the real ones.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from startup_sbom.context import ScanContext
from startup_sbom.errors import ParseError
from startup_sbom.models import (
    KEVInfo,
    OSInfo,
    Package,
    PackageType,
    VexOrigin,
    Vulnerability,
    VulnStatus,
)
from startup_sbom.net import HttpClient, url_allowed
from startup_sbom.vulns import feed_status, match_vulnerabilities, update_feeds
from startup_sbom.vulns.vex import (
    VENDOR_FEEDS,
    PurlMatcher,
    VexApplier,
    VexDocument,
    VexProduct,
    VexStatement,
    apply_vex,
)
from startup_sbom.vulns.vex.documents import MAX_VEX_BYTES, CsafVexFormat
from startup_sbom.vulns.vex.feeds import FeedIndex, feeds_for
from startup_sbom.vulns.vex.statements import parse_purl
from vulns.helpers import DATA, FakeOsv, Router, mkrec, pkg

MakeHttp = Callable[..., HttpClient]
MakeCtx = Callable[..., ScanContext]
VEX = DATA / "vex"
RH = VENDOR_FEEDS["redhat"]
SUSE = VENDOR_FEEDS["suse"]

OPENSSL = "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12"
LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
XZ_LIBS = "pkg:rpm/rocky/xz-libs@5.2.5-8.el9_0?arch=x86_64&distro=rocky-9.4"
GLIBC = "pkg:rpm/rocky/glibc@2.34-100.el9?arch=x86_64&distro=rocky-9.4"
RH_OPENSSL = "pkg:rpm/redhat/openssl@3.0.7-16.el9_2?arch=x86_64&epoch=1&distro=rhel-9.2"


def load(name: str) -> VexDocument:
    return VexDocument.load(VEX / name)


def rpm(purl: str, name: str, version: str, source: str, epoch: int | None = None) -> Package:
    return Package(
        id=purl,
        purl=purl,
        type=PackageType.RPM,
        name=name,
        version=version,
        epoch=epoch,
        source_name=source,
        source_version=version,
        arch="x86_64",
    )


def deb_openssl() -> Package:
    p = pkg("openssl", "3.0.11-1~deb12u2", purl=OPENSSL, source="openssl")
    return p.model_copy(update={"id": OPENSSL, "arch": "amd64"})


def vuln(pid: str, name: str, vid: str, **kw: Any) -> Vulnerability:
    return Vulnerability(
        id=vid, package=pid, package_name=name, installed_version="1", sources=["osv"], **kw
    )


def feed_host(root: Path, prefix: str, hits: list[str] | None = None) -> Callable[..., Any]:
    """Serve ``root`` below ``prefix`` like the vendor's directory listing does."""

    def handler(request: httpx.Request) -> httpx.Response:
        rel = request.url.path.removeprefix(prefix)
        if hits is not None:
            hits.append(rel)
        path = root / rel
        if request.url.path.startswith(prefix) and path.is_file():
            return httpx.Response(200, content=path.read_bytes())
        return httpx.Response(404)

    return handler


def rh_router(hits: list[str] | None = None, **more: Any) -> Router:
    return Router(
        security_access_redhat_com=feed_host(VEX / "redhat", "/data/csaf/v2/vex/", hits), **more
    )


@pytest.fixture
def rocky(vctx: MakeCtx) -> Callable[..., ScanContext]:
    def _make(**options: Any) -> ScanContext:
        ctx = vctx("Rocky Linux:9", os_id="rocky", **options)
        ctx.os = OSInfo(
            id="rocky", version_id="9.4", family="rhel", vuln_ecosystems=["Rocky Linux:9"]
        )
        return ctx

    return _make


# --------------------------------------------------------------------------- readers
def test_openvex_reader() -> None:
    doc = load("openvex.json")
    assert doc.format == "openvex"
    assert doc.source.startswith("openvex.json (sha256:")
    assert "/" not in doc.source  # the host path never reaches the report
    by_name = {s.vulnerability: s for s in doc.statements}
    assert set(by_name) == {
        "CVE-2024-6119",
        "GHSA-jfh8-c2jp-5v3q",
        "CVE-2099-0001",
        "CVE-2099-0003",
    }
    s = by_name["CVE-2024-6119"]
    assert s.ids == {"CVE-2024-6119", "GHSA-5X4M-0000-0000"}
    assert (s.status, s.justification) == (
        VulnStatus.NOT_AFFECTED,
        "vulnerable_code_not_in_execute_path",
    )
    assert s.statement == "X.509 name checks are never used on this host."
    assert (s.author, s.origin, s.timestamp) == (
        "Example Security Team",
        VexOrigin.USER,
        "2026-11-01T00:00:00Z",
    )
    # subcomponents of an image product are the packages the statement is about
    assert [p.label for p in by_name["GHSA-jfh8-c2jp-5v3q"].products] == [
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    ]
    assert by_name["CVE-2099-0001"].timestamp == "2026-11-02T00:00:00Z"
    # an unknown justification label is dropped, a non-purl product kept but unmatched
    assert by_name["CVE-2099-0003"].justification is None
    assert by_name["CVE-2099-0003"].products[0].purl is None


def test_cyclonedx_reader() -> None:
    doc = load("cdx-vex.json")
    assert doc.format == "cyclonedx"
    by_name = {s.vulnerability: s for s in doc.statements}
    assert set(by_name) == {"CVE-2024-6119", "CVE-2023-5678", "CVE-2023-0003"}
    assert by_name["CVE-2024-6119"].status is VulnStatus.AFFECTED
    assert by_name["CVE-2024-6119"].action == "update"
    fp = by_name["CVE-2023-5678"]
    assert fp.status is VulnStatus.NOT_AFFECTED
    assert fp.ids == {"CVE-2023-5678", "DSA-5585-1"}
    assert str(fp.products[0].purl) == "pkg:deb/debian/openssl@3.0.11-1~deb12u2"  # BOM-Link
    assert fp.timestamp == "2026-10-05T00:00:00Z"
    assert fp.author == "ACME PSIRT"
    nested = by_name["CVE-2023-0003"]  # nested component, mapped justification
    assert nested.justification == "inline_mitigations_already_exist"


def test_csaf_reader_user_document() -> None:
    doc = load("csaf-user.json")
    assert doc.format == "csaf"
    by_name = {s.vulnerability: s for s in doc.statements}
    assert set(by_name) == {"CVE-2024-6119", "ACME-2024-18"}
    s = by_name["CVE-2024-6119"]
    assert s.vendor is None  # unknown publisher: no platform scheme
    assert s.ids == {"CVE-2024-6119", "ACME-2024-17"}
    # the platform-only product has no purl and is dropped; the group flag applies
    assert [p.label for p in s.products] == ["appliance:openssl"]
    assert s.products[0].platform_cpe is None
    assert s.justification == "vulnerable_code_not_present"
    assert s.statement is None  # "Moderate" is a severity rating, not a statement
    assert by_name["ACME-2024-18"].action == "vendor_fix: Upgrade."


def test_csaf_reader_red_hat_document() -> None:
    raw = (VEX / "redhat/2024/cve-2024-0727.json").read_bytes()
    doc = VexDocument.parse(raw, source="rh", origin=VexOrigin.VENDOR)
    assert {s.vendor for s in doc.statements} == {"redhat"}  # from the publisher namespace
    by_status = {s.status: s for s in doc.statements}
    assert set(by_status) == {VulnStatus.AFFECTED, VulnStatus.NOT_AFFECTED, VulnStatus.FIXED}
    affected = by_status[VulnStatus.AFFECTED]
    assert affected.action == "no_fix_planned: Will not fix"
    assert affected.products[0].platform_cpe == "cpe:/o:redhat:enterprise_linux:9"
    assert by_status[VulnStatus.NOT_AFFECTED].justification == "component_not_present"


@pytest.mark.parametrize(
    ("data", "match"),
    [
        (b"", "not a JSON document"),
        (b"{not json", "not a JSON document"),
        (b"[]", "top level is not an object"),
        (b'"text"', "top level is not an object"),
        (b'{"bomFormat": "CycloneDX"}', "not an OpenVEX"),  # an SBOM without vulnerabilities
        (b'{"document": {"category": "csaf_security_advisory", "csaf_version": "2.0"}}', "not an"),
        (b'{"document": {"category": "csaf_vex", "csaf_version": "1.0"}}', "not an"),
        (b"[" * 100_000 + b"]" * 100_000, "not a JSON document"),  # absurd nesting
        (b"\xff\xfe\x00garbage", "not a JSON document"),
    ],
)
def test_reader_refuses_non_vex(data: bytes, match: str) -> None:
    with pytest.raises(ParseError, match=match):
        VexDocument.parse(data, source="x.json", origin=VexOrigin.USER)


def test_reader_size_cap_and_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ParseError, match="larger than"):
        VexDocument.parse(b" " * (MAX_VEX_BYTES + 1), source="big", origin=VexOrigin.USER)
    with pytest.raises(ParseError, match=r"cannot read VEX file nope\.json"):
        VexDocument.load(tmp_path / "nope.json")
    with pytest.raises(ParseError, match="cannot read"):
        VexDocument.load(tmp_path)  # a directory


def test_reader_tolerates_hostile_shapes() -> None:
    ugly = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "author": ["not", "a", "string"],
        "statements": [
            {"vulnerability": 42, "products": [{"@id": OPENSSL}], "status": "affected"},
            {"vulnerability": {"name": "CVE-1"}, "products": "nope", "status": "affected"},
            {"vulnerability": {"name": "CVE-2"}, "products": [None, 3], "status": "affected"},
            {
                "vulnerability": {"name": "CVE-3", "aliases": "GHSA-x"},
                "products": [{"@id": OPENSSL, "identifiers": "x"}],
                "status": "AFFECTED",
                "status_notes": "x" * 10_000,
            },
        ],
    }
    doc = VexDocument.parse(json.dumps(ugly).encode(), source="u", origin=VexOrigin.USER)
    (only,) = doc.statements
    assert only.ids == {"CVE-3"}
    assert only.author is None
    assert only.statement is not None
    assert len(only.statement) <= 500


# --------------------------------------------------------------------------- matching
@pytest.mark.parametrize(
    ("want", "scoped", "expected"),
    [
        ("pkg:deb/debian/openssl@3.0.11-1~deb12u2", False, True),
        ("pkg:deb/debian/openssl", False, True),  # no version: every version
        ("pkg:deb/debian/openssl@3.0.11-1~deb12u1", False, False),
        ("pkg:deb/ubuntu/openssl", False, False),  # other namespace
        ("pkg:deb/ubuntu/openssl", True, True),  # unless scoped by a platform
        ("pkg:rpm/debian/openssl", False, False),  # other type
        ("pkg:deb/debian/openssl?arch=arm64", False, False),
        ("pkg:deb/debian/openssl?arch=amd64&distro=debian-12.9", False, True),  # distro ignored
        ("pkg:deb/debian/openssl?repository_url=x&foo=bar", False, False),
        ("pkg:deb/debian/libssl3", False, False),
    ],
)
def test_purl_matcher_deb(want: str, scoped: bool, expected: bool) -> None:
    purl = parse_purl(want)
    assert purl is not None
    assert PurlMatcher.matches(purl, deb_openssl(), platform_scoped=scoped) is expected


@pytest.mark.parametrize(
    ("want", "expected"),
    [
        ("pkg:rpm/redhat/openssl@3.0.7-16.el9_2?arch=x86_64", True),
        ("pkg:rpm/redhat/openssl@1:3.0.7-16.el9_2", True),  # epoch inside the version
        ("pkg:rpm/redhat/openssl@2:3.0.7-16.el9_2", False),  # wrong epoch
        ("pkg:rpm/redhat/openssl@3.0.7-16.el9_2?epoch=1", True),
        ("pkg:rpm/redhat/openssl@3.0.7-16.el9_2?epoch=0", False),
        ("pkg:rpm/redhat/openssl?arch=src", True),  # source package covers its binaries
        ("pkg:rpm/redhat/openssl-libs?arch=src", False),
        ("pkg:rpm/redhat/openssl@3.0.7-16.el9_2?arch=src", True),
        ("pkg:rpm/redhat/openssl?arch=aarch64", False),
    ],
)
def test_purl_matcher_rpm(want: str, expected: bool) -> None:
    p = rpm(RH_OPENSSL, "openssl", "3.0.7-16.el9_2", "openssl", epoch=1)
    purl = parse_purl(want)
    assert purl is not None
    assert PurlMatcher.matches(purl, p, platform_scoped=True) is expected


def test_purl_matcher_pypi_and_garbage() -> None:
    django = pkg("Django", "4.2.0", PackageType.PYPI, purl="pkg:pypi/django@4.2.0")
    for want in ("pkg:pypi/Django", "pkg:pypi/django@4.2.0", "pkg:pypi/DJANGO"):
        purl = parse_purl(want)
        assert purl is not None
        assert PurlMatcher.matches(purl, django)
    broken = Package(id="not a purl", type=PackageType.DEB, name="x", version="1")
    purl = parse_purl("pkg:deb/debian/x")
    assert purl is not None
    assert not PurlMatcher.matches(purl, broken)
    assert parse_purl("pkg:") is None
    assert parse_purl(None) is None
    assert parse_purl("https://example.com") is None


@pytest.mark.parametrize(
    ("cpe", "os_id", "version", "expected"),
    [
        ("cpe:/o:redhat:enterprise_linux:9", "rhel", "9.4", True),
        ("cpe:/a:redhat:enterprise_linux:9::appstream", "rocky", "9.4", True),
        ("cpe:/o:redhat:enterprise_linux:8", "rhel", "9.4", False),
        ("cpe:/o:redhat:rhel_els:7", "rhel", "7.9", True),
        ("cpe:/a:redhat:rhel_eus:9.2::appstream", "rhel", "9.2", True),
        ("cpe:/a:redhat:rhel_eus:9.2::appstream", "rhel", "9.4", False),  # other minor
        ("cpe:/o:redhat:rhev_hypervisor:4.4::el8", "rhel", "8.6", False),
        ("cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*", "rhel", "9.0", True),
        ("cpe:/o:suse:sles:15:sp6", "rhel", "9.4", False),
        ("not a cpe", "rhel", "9.4", False),
        ("cpe:/o:redhat:enterprise_linux:9", "rhel", None, False),  # unknown version
    ],
)
def test_red_hat_platforms(cpe: str, os_id: str, version: str | None, expected: bool) -> None:
    assert RH.platform_matches(cpe, OSInfo(id=os_id, version_id=version)) is expected


@pytest.mark.parametrize(
    ("cpe", "os_id", "version", "expected"),
    [
        ("cpe:/o:suse:sles:15:sp6", "sles", "15.6", True),
        ("cpe:/o:suse:sles_sap:15:sp6", "sles_sap", "15.6", True),
        ("cpe:/o:suse:sles:15:sp5", "sles", "15.6", False),
        ("cpe:/o:suse:sles:15", "sles", "15", True),
        ("cpe:/o:suse:sles:15", "sles", "15.6", False),
        ("cpe:/o:suse:sles:16:16.0:server", "sles", "16.0", True),
        ("cpe:/o:suse:sle-micro:5.5", "sle-micro", "5.5", True),
        ("cpe:/o:opensuse:leap:15.6", "opensuse-leap", "15.6", True),
        ("cpe:/o:opensuse:leap:15.5", "opensuse-leap", "15.6", False),
        ("cpe:/o:opensuse:tumbleweed", "opensuse-tumbleweed", "20261201", True),
        ("cpe:/o:redhat:enterprise_linux:15", "sles", "15", False),
        ("cpe:/o:suse:sles:15:sp6", "sles", None, False),
    ],
)
def test_suse_platforms(cpe: str, os_id: str, version: str | None, expected: bool) -> None:
    assert SUSE.platform_matches(cpe, OSInfo(id=os_id, version_id=version)) is expected


def test_feed_selection(vctx: MakeCtx) -> None:
    ctx = vctx(os_id="rocky")
    assert [f.key for f in feeds_for(ctx)] == ["redhat"]
    ctx.options.vendor_vex = False
    assert feeds_for(ctx) == []
    deb = vctx(os_id="debian", vendor_vex=True)
    assert feeds_for(deb) == []
    assert any("no vendor VEX feed covers debian" in m for m in deb.limitations)
    assert feeds_for(vctx(os_id="debian")) == []  # auto: silent
    assert [f.key for f in feeds_for(vctx(os_id="sles"))] == ["suse"]
    assert feeds_for(vctx(os_id="centos")) == []  # Stream is not a RHEL rebuild


# --------------------------------------------------------------------------- precedence
def _stmt(
    status: VulnStatus, origin: VexOrigin, *, when: str | None = None, **kw: Any
) -> VexStatement:
    purl = parse_purl(kw.pop("purl", "pkg:deb/debian/openssl"))
    return VexStatement(
        vulnerability=kw.pop("vid", "CVE-2024-6119"),
        ids=VexStatement.id_set([kw.pop("ident", "CVE-2024-6119")]),
        products=(VexProduct(kw.pop("label", "p"), purl, kw.pop("cpe", None)),),
        status=status,
        origin=origin,
        source=kw.pop("source", origin.value),
        timestamp=when,
        **kw,
    )


def _apply(ctx: ScanContext, v: Vulnerability, *stmts: VexStatement) -> Vulnerability:
    (out,) = VexApplier(ctx, [deb_openssl()], stmts).apply([v])
    return out


def test_user_vex_downgrades_and_cites(vctx: MakeCtx) -> None:
    ctx = vctx()
    v = vuln(OPENSSL, "openssl", "CVE-2024-6119")
    out = _apply(ctx, v, _stmt(VulnStatus.NOT_AFFECTED, VexOrigin.USER, justification="x"))
    assert out.status is VulnStatus.NOT_AFFECTED
    assert out.status_before_vex is VulnStatus.AFFECTED
    assert [(c.origin, c.applied) for c in out.vex] == [(VexOrigin.USER, True)]
    assert v.status is VulnStatus.AFFECTED  # input never mutated


def test_alias_matching_ghsa_and_rhsa(vctx: MakeCtx) -> None:
    ctx = vctx()
    v = vuln(
        OPENSSL,
        "openssl",
        "CVE-2024-6119",
        aliases=["GHSA-5x4m-0000-0000"],
        advisories=["RHSA-2024:1234"],
    )
    for ident in ("ghsa-5x4m-0000-0000", "RHSA-2024:1234"):
        stmt = _stmt(VulnStatus.NOT_AFFECTED, VexOrigin.USER, ident=ident)
        assert _apply(ctx, v, stmt).status is VulnStatus.NOT_AFFECTED
    other = _stmt(VulnStatus.NOT_AFFECTED, VexOrigin.USER, ident="CVE-2024-0000")
    assert _apply(ctx, v, other).vex == []


def test_user_overrides_vendor(vctx: MakeCtx) -> None:
    ctx = vctx(os_id="rhel")
    ctx.os = OSInfo(id="rhel", version_id="9.4")
    p = rpm(RH_OPENSSL, "openssl", "3.0.7-16.el9_2", "openssl", epoch=1)
    v = vuln(p.id, "openssl", "CVE-2024-0727")
    vendor = _stmt(
        VulnStatus.NOT_AFFECTED,
        VexOrigin.VENDOR,
        vendor="redhat",
        purl="pkg:rpm/redhat/openssl",
        cpe="cpe:/o:redhat:enterprise_linux:9",
        ident="CVE-2024-0727",
        when="2026-12-01T00:00:00Z",
    )
    user = _stmt(
        VulnStatus.AFFECTED,
        VexOrigin.USER,
        purl="pkg:rpm/redhat/openssl",
        ident="CVE-2024-0727",
        when="2020-01-01T00:00:00Z",  # older, still wins: operator VEX beats vendor VEX
        action="patch",
    )
    (out,) = VexApplier(ctx, [p], [vendor, user]).apply([v])
    assert out.status is VulnStatus.AFFECTED
    assert out.status_before_vex is None
    assert [(c.origin, c.applied) for c in out.vex] == [
        (VexOrigin.USER, True),
        (VexOrigin.VENDOR, False),
    ]
    assert out.vex[1].note == "overridden by operator VEX"


def test_newest_wins_then_most_conservative(vctx: MakeCtx) -> None:
    ctx = vctx()
    v = vuln(OPENSSL, "openssl", "CVE-2024-6119")
    old = _stmt(VulnStatus.AFFECTED, VexOrigin.USER, when="2026-01-01T00:00:00Z")
    new = _stmt(VulnStatus.NOT_AFFECTED, VexOrigin.USER, when="2026-06-01T00:00:00+00:00")
    assert _apply(ctx, v, old, new).status is VulnStatus.NOT_AFFECTED
    tie = _stmt(VulnStatus.UNDER_INVESTIGATION, VexOrigin.USER, when="2026-06-01T00:00:00Z")
    out = _apply(ctx, v, new, tie)
    assert out.status is VulnStatus.UNDER_INVESTIGATION
    assert out.vex[1].note == "superseded by a newer or more conservative statement"
    # unparsable or naive timestamps never crash and sort as old
    odd = _stmt(VulnStatus.NOT_AFFECTED, VexOrigin.USER, when="yesterday-ish")
    naive = _stmt(VulnStatus.FIXED, VexOrigin.USER, when="2026-07-01T00:00:00")
    assert _apply(ctx, v, odd, naive).status is VulnStatus.FIXED


def test_user_affected_keeps_specific_state(vctx: MakeCtx) -> None:
    ctx = vctx()
    v = vuln(OPENSSL, "openssl", "CVE-2024-6119", status=VulnStatus.WILL_NOT_FIX)
    out = _apply(ctx, v, _stmt(VulnStatus.AFFECTED, VexOrigin.USER))
    assert out.status is VulnStatus.WILL_NOT_FIX
    raised = vuln(OPENSSL, "openssl", "CVE-2024-6119", status=VulnStatus.NOT_AFFECTED)
    assert _apply(ctx, raised, _stmt(VulnStatus.AFFECTED, VexOrigin.USER)).status is (
        VulnStatus.AFFECTED
    )


def test_vendor_statements_never_raise_or_unscoped(vctx: MakeCtx) -> None:
    ctx = vctx(os_id="rhel")
    ctx.os = OSInfo(id="rhel", version_id="9.4")
    p = rpm(RH_OPENSSL, "openssl", "3.0.7-16.el9_2", "openssl", epoch=1)
    v = vuln(p.id, "openssl", "CVE-2024-0727", status=VulnStatus.FIXED)
    affected = _stmt(
        VulnStatus.AFFECTED,
        VexOrigin.VENDOR,
        vendor="redhat",
        purl="pkg:rpm/redhat/openssl",
        cpe="cpe:/o:redhat:enterprise_linux:9",
        ident="CVE-2024-0727",
    )
    (out,) = VexApplier(ctx, [p], [affected]).apply([v])
    assert out.status is VulnStatus.FIXED  # a vendor "affected" is only cited
    assert out.vex[0].applied
    unscoped = _stmt(
        VulnStatus.NOT_AFFECTED,
        VexOrigin.VENDOR,
        vendor="redhat",
        purl="pkg:rpm/redhat/openssl",
        ident="CVE-2024-0727",
    )
    other_major = _stmt(
        VulnStatus.NOT_AFFECTED,
        VexOrigin.VENDOR,
        vendor="redhat",
        purl="pkg:rpm/redhat/openssl",
        cpe="cpe:/o:redhat:enterprise_linux:8",
        ident="CVE-2024-0727",
    )
    v2 = vuln(p.id, "openssl", "CVE-2024-0727")
    (out2,) = VexApplier(ctx, [p], [unscoped, other_major]).apply([v2])
    assert out2.vex == []
    assert out2.status is VulnStatus.AFFECTED


def test_kev_conflict_keeps_finding_actionable(vctx: MakeCtx) -> None:
    ctx = vctx(os_id="rhel")
    ctx.os = OSInfo(id="rhel", version_id="9.4")
    p = rpm(RH_OPENSSL, "openssl", "3.0.7-16.el9_2", "openssl", epoch=1)
    v = vuln(p.id, "openssl", "CVE-2024-0727", kev=KEVInfo(date_added="2026-01-01"))
    vendor = _stmt(
        VulnStatus.NOT_AFFECTED,
        VexOrigin.VENDOR,
        vendor="redhat",
        author="Red Hat Product Security",
        purl="pkg:rpm/redhat/openssl",
        cpe="cpe:/o:redhat:enterprise_linux:9",
        ident="CVE-2024-0727",
    )
    (out,) = VexApplier(ctx, [p], [vendor]).apply([v])
    assert out.status is VulnStatus.AFFECTED
    assert out.status_before_vex is None
    assert not out.vex[0].applied
    assert "CISA KEV" in (out.vex[0].note or "")
    assert any("CISA KEV" in w and "stays actionable" in w for w in ctx.warnings)
    # operator VEX is applied for a KEV CVE, but loudly
    user = _stmt(
        VulnStatus.NOT_AFFECTED,
        VexOrigin.USER,
        purl="pkg:rpm/redhat/openssl",
        ident="CVE-2024-0727",
    )
    (out2,) = VexApplier(ctx, [p], [vendor, user]).apply([v])
    assert out2.status is VulnStatus.NOT_AFFECTED
    assert any("operator VEX marks KEV-listed" in w for w in ctx.warnings)


def test_rebuild_note_and_unknown_package(vctx: MakeCtx) -> None:
    ctx = vctx(os_id="rocky")
    ctx.os = OSInfo(id="rocky", version_id="9.4")
    p = rpm(XZ_LIBS, "xz-libs", "5.2.5-8.el9_0", "xz")
    v = vuln(p.id, "xz-libs", "CVE-2024-3094")
    stmt = _stmt(
        VulnStatus.NOT_AFFECTED,
        VexOrigin.VENDOR,
        vendor="redhat",
        purl="pkg:rpm/redhat/xz?arch=src",
        cpe="cpe:/o:redhat:enterprise_linux:9",
        ident="CVE-2024-3094",
    )
    (out,) = VexApplier(ctx, [p], [stmt]).apply([v])
    assert out.status is VulnStatus.NOT_AFFECTED
    assert out.vex[0].note == "Red Hat statement matched on the rebuild rocky 9.4"
    orphan = vuln("pkg:rpm/rocky/gone@1", "gone", "CVE-2024-3094")
    assert VexApplier(ctx, [p], [stmt]).apply([orphan]) == [orphan]


# --------------------------------------------------------------------------- vendor feeds
def test_feed_index_parse() -> None:
    index = FeedIndex.parse((VEX / "redhat/changes.csv").read_bytes())
    assert index.paths == {
        "CVE-2024-3094": "2024/cve-2024-3094.json",
        "CVE-2023-4911": "2023/cve-2023-4911.json",
        "CVE-2024-0727": "2024/cve-2024-0727.json",
    }
    # the newer of two rows wins; traversal, blank stamps and junk rows are skipped
    assert index.changed["2024/cve-2024-0727.json"] == "2026-11-21T10:00:00+00:00"
    for bad in (b"", b"\xff\xfe", b'"../x.json","2026"\n', b"a,b,c\n"):
        with pytest.raises(Exception, match="vendor VEX"):
            FeedIndex.parse(bad)


def test_feed_urls_are_allow_listed() -> None:
    for feed in VENDOR_FEEDS.values():
        assert url_allowed(feed.index_url)
        assert url_allowed(feed.base_url + "2024/cve-2024-3094.json")
        assert not url_allowed(feed.base_url.rsplit("/", 2)[0] + "/other/x.json")
    assert not url_allowed("https://security.access.redhat.com/data/csaf/v2/advisories/x")
    assert not url_allowed("https://ftp.suse.com/pub/other/x")
    assert not url_allowed("https://security.access.redhat.com/data/csaf/v2/vex/../x")


def test_rhel_fixture_flips_cve_to_not_affected(
    fake_osv: FakeOsv,
    records: dict[str, Any],
    make_http: MakeHttp,
    rocky: Callable[..., ScanContext],
) -> None:
    records["RLSA-2024:0001"] = mkrec(
        "RLSA-2024:0001",
        "Rocky Linux:9",
        "xz",
        [{"introduced": "0"}, {"fixed": "5.2.5-9.el9"}],
        aliases=["CVE-2024-3094"],
    )
    fake_osv.add("Rocky Linux:9", "xz", "5.2.5-8.el9_0", "RLSA-2024:0001")
    hits: list[str] = []
    http = make_http(rh_router(hits, api_osv_dev=fake_osv))
    p = rpm(XZ_LIBS, "xz-libs", "5.2.5-8.el9_0", "xz")

    off = match_vulnerabilities(rocky(vendor_vex=False), [p], http)
    assert [(v.id, v.status) for v in off] == [("CVE-2024-3094", VulnStatus.AFFECTED)]
    assert hits == []

    ctx = rocky()
    (v,) = match_vulnerabilities(ctx, [p], http)
    assert v.status is VulnStatus.NOT_AFFECTED
    assert v.status_before_vex is VulnStatus.AFFECTED
    (claim,) = v.vex
    assert claim.author == "Red Hat Product Security"
    assert claim.justification == "vulnerable_code_not_present"
    assert claim.product == "red_hat_enterprise_linux_9:xz-libs"
    assert claim.source.endswith("/data/csaf/v2/vex/2024/cve-2024-3094.json")
    assert ctx.vex_sources == ["vendor:redhat"]
    assert hits == ["changes.csv", "2024/cve-2024-3094.json"]  # only the matched CVE

    # second scan: index and document come from the cache
    match_vulnerabilities(rocky(), [p], http)
    assert hits == ["changes.csv", "2024/cve-2024-3094.json"]


def test_offline_uses_cache(
    make_http: MakeHttp, rocky: Callable[..., ScanContext], tmp_path: Path
) -> None:
    cache = tmp_path / "vexcache"
    p = rpm(XZ_LIBS, "xz-libs", "5.2.5-8.el9_0", "xz")
    v = vuln(p.id, "xz-libs", "CVE-2024-3094")
    hits: list[str] = []
    # nothing cached: offline scan records a limitation and keeps the match
    cold = rocky(offline=True)
    out = apply_vex(cold, [v], [p], make_http(rh_router(hits), offline=True, cache=cache))
    assert out[0].status is VulnStatus.AFFECTED
    assert any("not available in the offline cache" in m for m in cold.limitations)
    assert hits == []
    # populate online once, then offline works with no network at all
    apply_vex(rocky(), [v], [p], make_http(rh_router(hits), cache=cache))
    seen = len(hits)
    warm = rocky(offline=True)
    out = apply_vex(warm, [v], [p], make_http(rh_router(hits), offline=True, cache=cache))
    assert out[0].status is VulnStatus.NOT_AFFECTED
    assert len(hits) == seen
    # index cached but a document missing: limitation, match kept
    other = vuln(p.id, "xz-libs", "CVE-2024-0727")
    miss = rocky(offline=True)
    out = apply_vex(miss, [other], [p], make_http(rh_router(hits), offline=True, cache=cache))
    assert out[0].status is VulnStatus.AFFECTED
    assert any("could not be retrieved from the offline cache" in m for m in miss.limitations)


def test_kev_conflict_end_to_end(
    fake_osv: FakeOsv,
    records: dict[str, Any],
    make_http: MakeHttp,
    rocky: Callable[..., ScanContext],
) -> None:
    records["RLSA-2023:5455"] = mkrec(
        "RLSA-2023:5455",
        "Rocky Linux:9",
        "glibc",
        [{"introduced": "0"}, {"fixed": "2.34-200.el9"}],
        aliases=["CVE-2023-4911"],
    )
    fake_osv.add("Rocky Linux:9", "glibc", "2.34-100.el9", "RLSA-2023:5455")
    kev = {
        "catalogVersion": "2026.12.01",
        "vulnerabilities": [{"cveID": "CVE-2023-4911", "dateAdded": "2023-11-21"}],
    }
    router = rh_router(api_osv_dev=fake_osv, www_cisa_gov=lambda r: httpx.Response(200, json=kev))
    ctx = rocky(kev=True)
    (v,) = match_vulnerabilities(
        ctx, [rpm(GLIBC, "glibc", "2.34-100.el9", "glibc")], make_http(router)
    )
    assert v.kev is not None
    assert v.status is VulnStatus.AFFECTED  # vendor not_affected refused
    assert not v.vex[0].applied
    assert any("CVE-2023-4911" in w and "CISA KEV" in w for w in ctx.warnings)


def test_feed_failures_are_limitations(
    make_http: MakeHttp, rocky: Callable[..., ScanContext]
) -> None:
    p = rpm(XZ_LIBS, "xz-libs", "5.2.5-8.el9_0", "xz")
    v = vuln(p.id, "xz-libs", "CVE-2024-3094")
    ctx = rocky()
    out = apply_vex(ctx, [v], [p], make_http(Router()))  # every host answers 503
    assert out == [v]
    assert any("index unavailable" in w for w in ctx.warnings)

    # the index lists the CVE but the document is garbage
    def broken(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("changes.csv"):
            return httpx.Response(200, content=(VEX / "redhat/changes.csv").read_bytes())
        return httpx.Response(200, content=b"<html>maintenance</html>")

    ctx2 = rocky()
    out = apply_vex(ctx2, [v], [p], make_http(Router(security_access_redhat_com=broken)))
    assert out == [v]
    assert any("1 of 1 documents could not be retrieved" in m for m in ctx2.limitations)


def test_operator_vex_files_in_scan(vctx: MakeCtx, make_http: MakeHttp, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    ctx = vctx(vex_files=(VEX / "openvex.json", VEX / "cdx-vex.json", bad))
    p = deb_openssl()
    vulns = [vuln(OPENSSL, "openssl", "CVE-2024-6119"), vuln(OPENSSL, "openssl", "CVE-2023-5678")]
    out = {v.id: v for v in apply_vex(ctx, vulns, [p], make_http(Router()))}
    # OpenVEX (2026-11-01, not_affected) is newer than the CycloneDX "exploitable" (2026-10-01)
    assert out["CVE-2024-6119"].status is VulnStatus.NOT_AFFECTED
    assert len(out["CVE-2024-6119"].vex) == 2
    assert out["CVE-2023-5678"].status is VulnStatus.NOT_AFFECTED  # false_positive via BOM-Link
    assert any(s.startswith("user:openvex:openvex.json") for s in ctx.vex_sources)
    assert any(s.startswith("user:cyclonedx:cdx-vex.json") for s in ctx.vex_sources)
    assert any("operator VEX not applied: bad.json" in m for m in ctx.limitations)
    assert any("vulnerability match(es) changed status" in m for m in ctx.limitations)
    assert apply_vex(ctx, [], [p], make_http(Router())) == []


def test_db_update_syncs_held_documents(
    make_http: MakeHttp, rocky: Callable[..., ScanContext], tmp_path: Path
) -> None:
    cache = tmp_path / "db"
    p = rpm(XZ_LIBS, "xz-libs", "5.2.5-8.el9_0", "xz")
    hits: list[str] = []
    apply_vex(
        rocky(),
        [vuln(p.id, "xz-libs", "CVE-2024-3094")],
        [p],
        make_http(rh_router(hits), cache=cache),
    )
    status = feed_status(make_http(Router(), cache=cache))
    assert status["redhat-vex"].startswith("cached: index of 3 CVEs, 1 documents")
    assert status["suse-vex"] == "missing"
    # the document changed upstream, another was withdrawn
    changed = tmp_path / "rh"
    (changed / "2024").mkdir(parents=True)
    (changed / "2024/cve-2024-3094.json").write_bytes(
        (VEX / "redhat/2024/cve-2024-3094.json").read_bytes()
    )
    (changed / "changes.csv").write_text('"2024/cve-2024-3094.json","2026-12-02T00:00:00+00:00"\n')
    hits.clear()
    router = Router(security_access_redhat_com=feed_host(changed, "/data/csaf/v2/vex/", hits))
    out = update_feeds(make_http(router, cache=cache))
    assert out["redhat-vex"] == "ok: index of 1 CVEs, 1 documents cached, 1 refreshed"
    assert out["suse-vex"].startswith("error:")
    assert hits == ["changes.csv", "2024/cve-2024-3094.json"]
    (changed / "changes.csv").write_text('"2024/cve-2024-0001.json","2026-12-02T00:00:00+00:00"\n')
    out = update_feeds(make_http(router, cache=cache), vendor_vex=True)
    assert out["redhat-vex"] == "ok: index of 1 CVEs, 0 documents cached, 0 refreshed, 1 withdrawn"
    skipped = update_feeds(make_http(router, cache=cache), vendor_vex=False)
    assert "redhat-vex" not in skipped


def test_suse_feed_end_to_end(vctx: MakeCtx, make_http: MakeHttp) -> None:
    ctx = vctx(os_id="sles")
    ctx.os = OSInfo(id="sles", version_id="15.6")
    p = rpm(
        "pkg:rpm/sles/liblzma5@5.4.1-150600.3.3.1?arch=x86_64",
        "liblzma5",
        "5.4.1-150600.3.3.1",
        "xz",
    )
    v = vuln(p.id, "liblzma5", "CVE-2024-3094")
    router = Router(ftp_suse_com=feed_host(VEX / "suse", "/pub/projects/security/csaf-vex/"))
    (out,) = apply_vex(ctx, [v], [p], make_http(router))
    assert out.status is VulnStatus.NOT_AFFECTED
    assert out.vex[0].author == "SUSE Product Security Team"
    assert out.vex[0].justification is None  # SUSE gives no flag; the status still counts
    assert out.vex[0].note is None  # SLES is SUSE's own distribution


def test_vendor_for_namespace() -> None:
    assert CsafVexFormat.vendor_for("https://www.redhat.com") == "redhat"
    assert CsafVexFormat.vendor_for("https://www.suse.com/") == "suse"
    assert CsafVexFormat.vendor_for("https://evilredhat.com") is None
    assert CsafVexFormat.vendor_for("https://redhat.com.evil.example") is None
    assert CsafVexFormat.vendor_for(None) is None


# --------------------------------------------------------------------------- CLI
def test_cli_vex_options(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from startup_sbom import cli

    monkeypatch.setenv("STARTUP_SBOM_CACHE_DIR", str(tmp_path / "cache"))
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    base = ["scan", f"dir:{root}", "--offline", "--sources", "none", "--no-eol", "-q"]
    runner = CliRunner()
    bad = tmp_path / "bad.json"
    bad.write_text('{"not": "vex"}')
    result = runner.invoke(cli.app, [*base, "--vex", str(bad)])
    assert result.exit_code == 2
    assert "not an OpenVEX" in result.output
    missing = runner.invoke(cli.app, [*base, "--vex", str(tmp_path / "nope.json")])
    assert missing.exit_code == 2
    out = tmp_path / "out"
    ok = runner.invoke(
        cli.app,
        [*base, "--vex", str(VEX / "openvex.json"), "--vex", str(VEX / "csaf-user.json"),
         "--no-vendor-vex", "-f", "openvex", "-f", "json", "-o", str(out)],
    )  # fmt: skip
    assert ok.exit_code == 0, ok.output
    assert json.loads((out / "vex.openvex.json").read_text())["statements"] == []
    report = json.loads((out / "report.json").read_text())
    assert report["metadata"]["schema_version"] == "2.3"
