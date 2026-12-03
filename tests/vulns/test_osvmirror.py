"""Offline OSV mirror from bulk exports: indexing, local matching, OsvSource integration."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from startup_sbom.context import ScanContext
from startup_sbom.errors import NetworkError
from startup_sbom.models import PackageType, VulnStatus
from startup_sbom.net import HttpClient
from startup_sbom.vulns import match_vulnerabilities
from startup_sbom.vulns.osv import OsvQuery, OsvSource
from startup_sbom.vulns.osvmirror import (
    REDISTRIBUTABLE,
    SUPPORTED,
    OsvMirror,
    bulk_name,
    parse_selection,
)
from vulns.helpers import FakeOsv, mkrec, pkg

MakeHttp = Callable[..., HttpClient]
MakeCtx = Callable[..., ScanContext]


def _zip(records: list[dict[str, Any]], extra: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rec in records:
            zf.writestr(f"{rec['id']}.json", json.dumps(rec))
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


class BulkServer:
    """Serves ``/<Ecosystem>/all.zip`` exports; anything else is a 404."""

    def __init__(self, exports: dict[str, bytes]) -> None:
        self.exports = exports
        self.paths: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.paths.append(path)
        for eco, body in self.exports.items():
            if path in (f"/{eco}/all.zip", f"/{eco.replace(' ', '%20')}/all.zip"):
                return httpx.Response(200, content=body, headers={"ETag": f'"{len(body)}"'})
        return httpx.Response(404)


@pytest.fixture
def debian_records(records: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in records.values() if r["id"].startswith(("DEBIAN-", "DSA-"))]


def _mirror(
    make_http: MakeHttp, tmp_path: Path, exports: dict[str, bytes]
) -> tuple[Path, BulkServer]:
    cache = tmp_path / "cache"
    server = BulkServer(exports)
    http = make_http(server, cache=cache)
    mirror = OsvMirror(http)
    for eco in exports:
        assert mirror.update(eco).startswith("ok: ")
    return cache, server


# --------------------------------------------------------------------------- selection
def test_parse_selection() -> None:
    assert parse_selection("all") == list(SUPPORTED)
    assert parse_selection("redistributable") == list(REDISTRIBUTABLE)
    assert parse_selection("debian, PyPI,debian") == ["Debian", "PyPI"]
    assert parse_selection("red hat") == ["Red Hat"]
    assert parse_selection(" , ") == []
    with pytest.raises(ValueError, match="unknown OSV ecosystem"):
        parse_selection("Debian,../../etc")


def test_redistributable_excludes_restrictive_licences() -> None:
    assert {"Chainguard", "Wolfi", "Alpaquita"}.isdisjoint(REDISTRIBUTABLE)
    assert set(REDISTRIBUTABLE) < set(SUPPORTED)


@pytest.mark.parametrize(
    ("eco", "bulk"),
    [("Debian:12", "Debian"), ("Ubuntu:22.04:LTS", "Ubuntu"), ("PyPI", "PyPI"), ("", "")],
)
def test_bulk_name(eco: str, bulk: str) -> None:
    assert bulk_name(eco) == bulk


def test_bulk_url_is_quoted_and_allowed() -> None:
    from startup_sbom.net import url_allowed

    url = OsvMirror.url("Red Hat")
    assert url.endswith("/Red%20Hat/all.zip")
    assert url_allowed(url)


# --------------------------------------------------------------------------- matching
def test_offline_scan_matches_from_mirror(
    make_http: MakeHttp, vctx: MakeCtx, tmp_path: Path, debian_records: list[dict[str, Any]]
) -> None:
    cache, _ = _mirror(make_http, tmp_path, {"Debian": _zip(debian_records)})
    ver = "3.0.11-1~deb12u2"
    packages = [pkg("libssl3", ver, source="openssl", source_version=ver)]
    ctx = vctx("Debian:12", offline=True)
    offline = HttpClient(offline=True, cache_dir=cache)
    vulns = match_vulnerabilities(ctx, packages, offline)
    ids = sorted({v.id for v in vulns})
    assert ids == ["CVE-2023-5678", "CVE-2024-6119"]
    v = next(v for v in vulns if v.id == "CVE-2024-6119")
    assert v.fixed_versions == ["3.0.14-1~deb12u2"]
    assert v.status is VulnStatus.AFFECTED
    assert not any("no cached vulnerability data" in m for m in ctx.limitations)


def test_mirror_equals_fake_online_answers(
    make_http: MakeHttp,
    vctx: MakeCtx,
    tmp_path: Path,
    debian_records: list[dict[str, Any]],
    fake_osv: FakeOsv,
) -> None:
    ver = "3.0.11-1~deb12u2"
    fake_osv.add("Debian:12", "openssl", ver, "DEBIAN-CVE-2024-6119", "DSA-5764-1")
    fake_osv.add("Debian:12", "openssl", ver, "DEBIAN-CVE-2023-5678")
    packages = [pkg("openssl", ver, source="openssl", source_version=ver)]
    online = match_vulnerabilities(vctx("Debian:12"), packages, make_http(fake_osv))
    cache, _ = _mirror(make_http, tmp_path / "m", {"Debian": _zip(debian_records)})
    offline = match_vulnerabilities(
        vctx("Debian:12", offline=True), packages, HttpClient(offline=True, cache_dir=cache)
    )
    dump = [v.model_dump() for v in online]
    assert [v.model_dump() for v in offline] == dump


def test_fixed_version_is_not_reported(
    make_http: MakeHttp, vctx: MakeCtx, tmp_path: Path, debian_records: list[dict[str, Any]]
) -> None:
    cache, _ = _mirror(make_http, tmp_path, {"Debian": _zip(debian_records)})
    ver = "3.0.15-1~deb12u1"  # newer than every fix
    packages = [pkg("openssl", ver, source="openssl", source_version=ver)]
    ctx = vctx("Debian:12", offline=True)
    vulns = match_vulnerabilities(ctx, packages, HttpClient(offline=True, cache_dir=cache))
    assert "CVE-2024-6119" not in {v.id for v in vulns}


def test_ecosystem_release_and_name_must_match(make_http: MakeHttp, tmp_path: Path) -> None:
    recs = [
        mkrec("DEB-A", "Debian:11", "bash", [{"introduced": "0"}, {"fixed": "9"}]),
        mkrec("DEB-B", "Debian:12", "bash", [{"introduced": "0"}, {"fixed": "9"}]),
        mkrec("DEB-C", "Debian:12", "dash", [{"introduced": "0"}, {"fixed": "9"}]),
        mkrec("DEB-W", "Debian:12", "bash", [{"introduced": "0"}], withdrawn="2026-01-01"),
    ]
    cache, _ = _mirror(make_http, tmp_path, {"Debian": _zip(recs)})
    mirror = OsvMirror(HttpClient(offline=True, cache_dir=cache))
    q12 = OsvQuery("Debian:12", "bash", "5.2-1")
    q13 = OsvQuery("Debian:13", "bash", "5.2-1")
    assert mirror.query([q12, q13]) == {
        q12: [("DEB-B", "2026-10-01T00:00:00Z")],
        q13: [],
    }
    assert mirror.record("DEB-B") is not None
    assert mirror.record("NOPE") is None


def test_base_ecosystem_query_covers_streams(make_http: MakeHttp, tmp_path: Path) -> None:
    recs = [
        mkrec("RHSA-1", "Red Hat:enterprise_linux:9::baseos", "curl", [{"introduced": "0"}]),
        mkrec("RHSA-2", "Red Hatter", "curl", [{"introduced": "0"}]),  # not a stream
    ]
    cache, _ = _mirror(make_http, tmp_path, {"Red Hat": _zip(recs)})
    mirror = OsvMirror(HttpClient(offline=True, cache_dir=cache))
    q = OsvQuery("Red Hat", "curl", "7.76.1-29.el9")
    assert [vid for vid, _ in mirror.query([q])[q]] == ["RHSA-1"]


def test_pypi_names_are_normalised(make_http: MakeHttp, tmp_path: Path) -> None:
    recs = [mkrec("PYSEC-1", "PyPI", "Jinja2", [{"introduced": "0"}, {"fixed": "3.1.3"}])]
    cache, _ = _mirror(make_http, tmp_path, {"PyPI": _zip(recs)})
    mirror = OsvMirror(HttpClient(offline=True, cache_dir=cache))
    q = OsvQuery("PyPI", "jinja2", "3.1.2")
    assert [vid for vid, _ in mirror.query([q])[q]] == ["PYSEC-1"]
    q_fixed = OsvQuery("PyPI", "jinja2", "3.1.3")
    assert mirror.query([q_fixed])[q_fixed] == []


def test_explicit_versions_list(make_http: MakeHttp, tmp_path: Path) -> None:
    rec = {
        "id": "GHSA-x",
        "modified": "2026-01-01T00:00:00Z",
        "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"}, "versions": ["1.0.0"]}],
    }
    cache, _ = _mirror(make_http, tmp_path, {"npm": _zip([rec])})
    mirror = OsvMirror(HttpClient(offline=True, cache_dir=cache))
    hit, miss = OsvQuery("npm", "left-pad", "1.0.0"), OsvQuery("npm", "left-pad", "1.0.1")
    result = mirror.query([hit, miss])
    assert result[hit] == [("GHSA-x", "2026-01-01T00:00:00Z")]
    assert result[miss] == []


def test_hostile_and_broken_members_are_skipped(make_http: MakeHttp, tmp_path: Path) -> None:
    good = mkrec("ALPINE-1", "Alpine:v3.20", "musl", [{"introduced": "0"}, {"fixed": "2"}])
    junk = {
        "not-json.json": b"{nope",
        "list.json": b"[1, 2]",
        "no-id.json": json.dumps({"affected": []}).encode(),
        "bad-affected.json": json.dumps({"id": "X", "affected": [1, {"package": 5}]}).encode(),
        "README.txt": b"hello",
        "dir/": b"",
    }
    cache, _ = _mirror(make_http, tmp_path, {"Alpine": _zip([good], junk)})
    mirror = OsvMirror(HttpClient(offline=True, cache_dir=cache))
    q = OsvQuery("Alpine:v3.20", "musl", "1.2.5-r0")
    assert [vid for vid, _ in mirror.query([q])[q]] == ["ALPINE-1"]


def test_oversized_member_is_ignored(
    make_http: MakeHttp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("startup_sbom.vulns.osvmirror.MAX_RECORD_BYTES", 10)
    rec = mkrec("ALPINE-1", "Alpine:v3.20", "musl", [{"introduced": "0"}])
    cache, _ = _mirror(make_http, tmp_path, {"Alpine": _zip([rec])})
    mirror = OsvMirror(HttpClient(offline=True, cache_dir=cache))
    q = OsvQuery("Alpine:v3.20", "musl", "1")
    assert mirror.query([q]) == {q: []}


def test_corrupt_export_means_not_covered(make_http: MakeHttp, tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    http = make_http(BulkServer({"Alpine": b"this is not a zip"}), cache=cache)
    with pytest.raises(Exception, match="zip"):
        OsvMirror(http).update("Alpine")
    mirror = OsvMirror(HttpClient(offline=True, cache_dir=cache))
    assert not mirror.covers("Alpine:v3.20")
    q = OsvQuery("Alpine:v3.20", "musl", "1")
    assert mirror.query([q]) == {}


def test_update_missing_export(make_http: MakeHttp, tmp_path: Path) -> None:
    http = make_http(BulkServer({}), cache=tmp_path / "cache")
    with pytest.raises(NetworkError, match="404"):
        OsvMirror(http).update("Debian")


def test_index_is_cached_and_reused(
    make_http: MakeHttp,
    tmp_path: Path,
    debian_records: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache, _ = _mirror(make_http, tmp_path, {"Debian": _zip(debian_records)})
    indexes = [p for p in cache.rglob("*.meta.json") if "osv-index" in p.read_text()]
    assert len(indexes) == 1
    scans: list[str] = []
    original = zipfile.ZipFile.infolist

    def spy(self: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
        scans.append("scan")
        return original(self)

    monkeypatch.setattr(zipfile.ZipFile, "infolist", spy)
    assert OsvMirror(HttpClient(offline=True, cache_dir=cache)).covers("Debian:12")
    assert scans == []  # no full re-scan of the export


def test_status_lists_cached_exports(
    make_http: MakeHttp, tmp_path: Path, debian_records: list[dict[str, Any]]
) -> None:
    cache, _ = _mirror(make_http, tmp_path, {"Debian": _zip(debian_records)})
    status = OsvMirror(HttpClient(offline=True, cache_dir=cache)).status()
    assert list(status) == ["Debian"]
    assert status["Debian"].startswith("cached ")


# --------------------------------------------------------------------------- OsvSource
def test_online_scan_never_uses_or_downloads_the_mirror(
    make_http: MakeHttp,
    vctx: MakeCtx,
    tmp_path: Path,
    debian_records: list[dict[str, Any]],
    fake_osv: FakeOsv,
) -> None:
    cache, _ = _mirror(make_http, tmp_path, {"Debian": _zip(debian_records)})
    ver = "3.0.11-1~deb12u2"
    packages = [pkg("openssl", ver, source="openssl", source_version=ver)]
    # the fake API knows nothing: an online scan must trust it, not the mirror
    vulns = match_vulnerabilities(vctx("Debian:12"), packages, make_http(fake_osv, cache=cache))
    assert vulns == []
    assert fake_osv.batches  # the API was asked


def test_offline_mirror_wins_over_stale_query_cache(
    make_http: MakeHttp,
    vctx: MakeCtx,
    tmp_path: Path,
    debian_records: list[dict[str, Any]],
) -> None:
    cache, _ = _mirror(make_http, tmp_path, {"Debian": _zip(debian_records)})
    ver = "3.0.11-1~deb12u2"
    offline = HttpClient(offline=True, cache_dir=cache)
    q = OsvQuery("Debian:12", "openssl", ver)
    offline.cache_put_json("osv-query", q.cache_key, [])  # an old "no vulns" answer
    packages = [pkg("openssl", ver, source="openssl", source_version=ver)]
    vulns = match_vulnerabilities(vctx("Debian:12", offline=True), packages, offline)
    assert "CVE-2024-6119" in {v.id for v in vulns}


def test_offline_without_mirror_still_uses_query_cache_and_reports_gaps(
    vctx: MakeCtx, tmp_path: Path
) -> None:
    offline = HttpClient(offline=True, cache_dir=tmp_path / "empty")
    ctx = vctx("Debian:12", offline=True)
    packages = [pkg("bash", "5.2-1", source="bash", source_version="5.2-1")]
    assert match_vulnerabilities(ctx, packages, offline) == []
    assert any("no cached vulnerability data" in m for m in ctx.limitations)


def test_language_package_offline(make_http: MakeHttp, vctx: MakeCtx, tmp_path: Path) -> None:
    rec = mkrec("PYSEC-2", "PyPI", "requests", [{"introduced": "0"}, {"fixed": "2.32.0"}])
    cache, _ = _mirror(make_http, tmp_path, {"PyPI": _zip([rec])})
    packages = [pkg("requests", "2.31.0", PackageType.PYPI)]
    ctx = vctx(offline=True)
    vulns = OsvSource(HttpClient(offline=True, cache_dir=cache)).match(ctx, packages)
    assert [v.id for v in vulns] == ["PYSEC-2"]
    assert vulns[0].fixed_versions == ["2.32.0"]
