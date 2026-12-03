"""Offline intel bundles: round trip, and every way a hostile or broken bundle is refused."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from startup_sbom.errors import BundleError, TargetError
from startup_sbom.net import HttpClient
from startup_sbom.sources.compression import zstd_module
from startup_sbom.vulns.bundle import (
    FORMAT,
    MANIFEST,
    BundleManifest,
    OfflineBundle,
    cache_relpath_ok,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _populated_cache(root: Path) -> Path:
    """A cache with one fetched feed, one derived JSON entry and intel articles."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"catalogVersion": "1", "vulnerabilities": []})

    http = HttpClient(cache_dir=root, retries=0, transport=httpx.MockTransport(handler))
    http.get(KEV_URL, ttl=60)
    http.cache_put_json("epss", "latest", {"date": "2026-12-01"})
    (root / "intel").mkdir()
    (root / "intel" / "article.txt").write_text("copyrighted article text")
    (root / "http" / ".tmp-partial").write_bytes(b"half a download")
    return root


def _files(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _tar_zst(dest: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with (
        dest.open("wb") as raw,
        zstd_module().ZstdFile(raw, mode="wb") as zf,
        tarfile.open(fileobj=zf, mode="w|", format=tarfile.PAX_FORMAT) as tar,
    ):
        for info, data in members:
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return dest


def _reg(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info, data


def _manifest(content: dict[str, bytes], **overrides: Any) -> bytes:
    doc: dict[str, Any] = {
        "format": FORMAT,
        "version": 1,
        "created": "2026-12-03T00:00:00+00:00",
        "tool_version": "test",
        "sources": {},
        "files": [
            {"path": p, "sha256": hashlib.sha256(d).hexdigest(), "size": len(d)}
            for p, d in content.items()
        ],
    }
    doc.update(overrides)
    return json.dumps(doc).encode()


BuildBundle = Callable[..., Path]


@pytest.fixture
def craft(tmp_path: Path) -> BuildBundle:
    """Build a bundle by hand: a manifest for ``content`` plus the given members."""

    def _craft(
        content: dict[str, bytes],
        members: list[tuple[tarfile.TarInfo, bytes | None]] | None = None,
        **manifest: Any,
    ) -> Path:
        body = _manifest(content, **manifest)
        listed = [_reg(f"cache/{p}", d) for p, d in content.items()]
        return _tar_zst(
            tmp_path / "crafted.tar.zst",
            [_reg(MANIFEST, body), *(listed if members is None else members)],
        )

    return _craft


# --------------------------------------------------------------------------- round trip
def test_export_import_round_trip(tmp_path: Path) -> None:
    src = _populated_cache(tmp_path / "src")
    bundle = tmp_path / "out" / "intel.tar.zst"
    manifest = OfflineBundle(src).export(bundle)
    assert bundle.is_file()
    assert not list(bundle.parent.glob(".tmp-*"))
    assert manifest.sources == {"www.cisa.gov": 1, "epss": 1}
    assert all(not f.path.startswith("intel/") for f in manifest.files)
    assert all(".tmp-" not in f.path for f in manifest.files)

    dst = tmp_path / "air"
    imported = OfflineBundle(dst).import_bundle(bundle)
    assert [f.path for f in imported.files] == [f.path for f in manifest.files]
    expected = {k: v for k, v in _files(src).items() if not k.startswith("intel/")}
    expected = {k: v for k, v in expected.items() if ".tmp-" not in k}
    assert _files(dst) == expected
    # the imported cache serves offline exactly what the source served
    offline = HttpClient(offline=True, cache_dir=dst)
    assert offline.get(KEV_URL, ttl=60).json()["catalogVersion"] == "1"
    assert offline.cache_get_json("epss", "latest", 1.0) == {"date": "2026-12-01"}


def test_import_is_idempotent_and_overwrites(tmp_path: Path) -> None:
    src = _populated_cache(tmp_path / "src")
    bundle = tmp_path / "b.tar.zst"
    OfflineBundle(src).export(bundle)
    dst = tmp_path / "dst"
    OfflineBundle(dst).import_bundle(bundle)
    victim = next(p for p in dst.rglob("*") if p.is_file())
    victim.write_bytes(b"locally modified")
    OfflineBundle(dst).import_bundle(bundle)
    assert victim.read_bytes() != b"locally modified"
    assert not list(dst.glob(".import-*"))


def test_export_of_empty_or_missing_cache(tmp_path: Path) -> None:
    with pytest.raises(BundleError, match="empty"):
        OfflineBundle(tmp_path / "missing").export(tmp_path / "x.tar.zst")
    (tmp_path / "only-intel" / "intel").mkdir(parents=True)
    (tmp_path / "only-intel" / "intel" / "a").write_text("x")
    with pytest.raises(BundleError, match="empty"):
        OfflineBundle(tmp_path / "only-intel").export(tmp_path / "x.tar.zst")
    assert not (tmp_path / "x.tar.zst").exists()


def test_export_skips_symlinks(tmp_path: Path) -> None:
    src = _populated_cache(tmp_path / "src")
    secret = tmp_path / "secret"
    secret.write_text("host secret")
    (src / "http" / "link").symlink_to(secret)
    manifest = OfflineBundle(src).export(tmp_path / "b.tar.zst")
    assert "http/link" not in {f.path for f in manifest.files}


def test_sha256_pin(tmp_path: Path) -> None:
    src = _populated_cache(tmp_path / "src")
    bundle = tmp_path / "b.tar.zst"
    OfflineBundle(src).export(bundle)
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    OfflineBundle(tmp_path / "a").import_bundle(bundle, expect_sha256=digest.upper())
    OfflineBundle(tmp_path / "b").import_bundle(bundle, expect_sha256=f"sha256:{digest}")
    with pytest.raises(BundleError, match="expected sha256:0000"):
        OfflineBundle(tmp_path / "c").import_bundle(bundle, expect_sha256="0" * 64)
    assert not (tmp_path / "c").exists()


def test_bundle_error_is_a_usage_error() -> None:
    assert issubclass(BundleError, TargetError)  # exit code 2 in the CLI


# --------------------------------------------------------------------------- hostile bundles
GOOD = {"http/ab/abcdef": b"body", "http/ab/abcdef.meta.json": b"{}"}


def _assert_refused(bundle: Path, tmp_path: Path, match: str) -> None:
    dst = tmp_path / "victim-cache"
    dst.mkdir(exist_ok=True)
    (dst / "keep.txt").write_text("untouched")
    with pytest.raises(BundleError, match=match):
        OfflineBundle(dst).import_bundle(bundle)
    # nothing was committed and the staging area is gone
    assert sorted(p.name for p in dst.iterdir()) == ["keep.txt"]


def test_crafted_good_bundle_is_accepted(craft: BuildBundle, tmp_path: Path) -> None:
    OfflineBundle(tmp_path / "ok").import_bundle(craft(GOOD))
    assert _files(tmp_path / "ok") == GOOD


def test_tampered_content(craft: BuildBundle, tmp_path: Path) -> None:
    members = [_reg("cache/http/ab/abcdef", b"evil"), _reg("cache/http/ab/abcdef.meta.json", b"{}")]
    _assert_refused(craft(GOOD, members), tmp_path, "size|SHA-256")


def test_tampered_same_size(craft: BuildBundle, tmp_path: Path) -> None:
    members = [_reg("cache/http/ab/abcdef", b"BODY"), _reg("cache/http/ab/abcdef.meta.json", b"{}")]
    _assert_refused(craft(GOOD, members), tmp_path, "SHA-256")


def test_unlisted_member(craft: BuildBundle, tmp_path: Path) -> None:
    members = [*(_reg(f"cache/{p}", d) for p, d in GOOD.items()), _reg("cache/http/zz", b"x")]
    _assert_refused(craft(GOOD, members), tmp_path, "unexpected entry")


@pytest.mark.parametrize(
    "name",
    [
        "cache/../../etc/passwd",
        "/etc/passwd",
        "cache//etc/passwd",
        "cache/http/../../x",
        "../cache/http/ab/abcdef",
        "other/http/ab/abcdef",
    ],
)
def test_path_tricks(craft: BuildBundle, tmp_path: Path, name: str) -> None:
    members = [_reg(name, b"body")]
    _assert_refused(craft(GOOD, members), tmp_path, "unexpected entry")
    assert not (tmp_path / "etc").exists()


@pytest.mark.parametrize(
    "kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.DIRTYPE]
)
def test_non_regular_members(craft: BuildBundle, tmp_path: Path, kind: bytes) -> None:
    info = tarfile.TarInfo("cache/http/ab/abcdef")
    info.type = kind
    info.linkname = "/etc/passwd"
    _assert_refused(craft(GOOD, [(info, None)]), tmp_path, "not a regular file")


def test_duplicate_member(craft: BuildBundle, tmp_path: Path) -> None:
    one = {"http/ab/abcdef": b"body"}
    members = [_reg("cache/http/ab/abcdef", b"body"), _reg("cache/http/ab/abcdef", b"body")]
    _assert_refused(craft(one, members), tmp_path, "unexpected entry")


def test_truncated_bundle(craft: BuildBundle, tmp_path: Path) -> None:
    members = [_reg("cache/http/ab/abcdef", b"body")]
    _assert_refused(craft(GOOD, members), tmp_path, "truncated")


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        ({"format": "something-else"}, "not a startup-sbom intel bundle"),
        ({"version": 2}, "unsupported bundle version"),
        ({"files": "nope"}, "no usable file list"),
        ({"files": [1]}, "not an object"),
        ({"files": [{"path": "../x", "sha256": "0" * 64, "size": 1}]}, "unsafe"),
        ({"files": [{"path": "intel/a", "sha256": "0" * 64, "size": 1}]}, "unsafe"),
        ({"files": [{"path": "http/a", "sha256": "xyz", "size": 1}]}, "bad digest"),
        ({"files": [{"path": "http/a", "sha256": "0" * 64, "size": -1}]}, "bad size"),
        ({"files": [{"path": "http/a", "sha256": "0" * 64, "size": True}]}, "bad size"),
        ({"files": [{"path": "http/a", "sha256": "0" * 64, "size": 2**40}]}, "bad size"),
        (
            {"files": [{"path": "http/a", "sha256": "0" * 64, "size": 1}] * 2},
            "duplicate",
        ),
    ],
)
def test_bad_manifests(
    craft: BuildBundle, tmp_path: Path, overrides: dict[str, Any], match: str
) -> None:
    _assert_refused(craft(GOOD, [], **overrides), tmp_path, match)


def test_manifest_must_come_first(tmp_path: Path) -> None:
    body = _manifest(GOOD)
    members = [*(_reg(f"cache/{p}", d) for p, d in GOOD.items()), _reg(MANIFEST, body)]
    _assert_refused(_tar_zst(tmp_path / "b.tar.zst", members), tmp_path, "start with its manifest")


def test_manifest_not_json(tmp_path: Path) -> None:
    bundle = _tar_zst(tmp_path / "b.tar.zst", [_reg(MANIFEST, b"{not json")])
    _assert_refused(bundle, tmp_path, "not valid JSON")


def test_empty_archive(tmp_path: Path) -> None:
    _assert_refused(_tar_zst(tmp_path / "b.tar.zst", []), tmp_path, "start with its manifest")


@pytest.mark.parametrize(
    "payload",
    [b"", b"definitely not zstd", b"\x28\xb5\x2f\xfd" + b"\x00" * 20],
)
def test_not_a_bundle(tmp_path: Path, payload: bytes) -> None:
    bundle = tmp_path / "b.tar.zst"
    bundle.write_bytes(payload)
    _assert_refused(bundle, tmp_path, "cannot read bundle|start with its manifest")


def test_truncated_compressed_stream(tmp_path: Path) -> None:
    src = _populated_cache(tmp_path / "src")
    bundle = tmp_path / "b.tar.zst"
    OfflineBundle(src).export(bundle)
    data = bundle.read_bytes()
    bundle.write_bytes(data[: len(data) // 2])
    _assert_refused(bundle, tmp_path, "cannot read bundle|truncated|SHA-256|size")


# --------------------------------------------------------------------------- helpers
@pytest.mark.parametrize(
    ("path", "ok"),
    [
        ("http/ab/abc", True),
        ("http/ab/abc.meta.json", True),
        ("vex/vendor/x.json", True),  # any future cache tree travels too
        ("intel/a", False),
        ("http/../x", False),
        ("/http/x", False),
        ("http//x", False),
        ("http/.tmp-123", False),
        (".import-1/x", False),
        ("a/b/c/d/e/f/g", False),
        ("", False),
        ("http/x y", False),
        ("http/\x00", False),
    ],
)
def test_cache_relpath_ok(path: str, ok: bool) -> None:
    assert cache_relpath_ok(path) is ok


def test_manifest_parse_ignores_bogus_sources() -> None:
    raw = _manifest(GOOD, sources={"a": 1, "b": "x", "c": True})
    assert BundleManifest.parse(raw).sources == {"a": 1}
    assert BundleManifest.parse(_manifest(GOOD, sources=[1])).sources == {}


# --------------------------------------------------------------------------- vendor VEX
def test_bundle_carries_vendor_vex_for_offline_scans(
    make_http: Callable[..., HttpClient], vctx: Callable[..., Any], tmp_path: Path
) -> None:
    import vulns.test_vex as vexdata
    from startup_sbom.models import OSInfo, VulnStatus
    from startup_sbom.vulns.vex import apply_vex

    def rocky(**options: Any) -> Any:
        ctx = vctx("Rocky Linux:9", os_id="rocky", **options)
        ctx.os = OSInfo(
            id="rocky", version_id="9.4", family="rhel", vuln_ecosystems=["Rocky Linux:9"]
        )
        return ctx

    pkg = vexdata.rpm(vexdata.XZ_LIBS, "xz-libs", "5.2.5-8.el9_0", "xz")
    vuln = vexdata.vuln(pkg.id, "xz-libs", "CVE-2024-3094")
    online_cache = tmp_path / "online"
    apply_vex(rocky(), [vuln], [pkg], make_http(vexdata.rh_router(), cache=online_cache))
    bundle = tmp_path / "intel.tar.zst"
    manifest = OfflineBundle(online_cache).export(bundle)
    # `sources` maps each cache tree to its file count; the vendor VEX feed must be in it.
    assert manifest.sources.get("security.access.redhat.com", 0) > 0

    air = tmp_path / "air"
    OfflineBundle(air).import_bundle(bundle)
    hits: list[str] = []
    ctx = rocky(offline=True)
    offline = make_http(vexdata.rh_router(hits), offline=True, cache=air)
    out = apply_vex(ctx, [vuln], [pkg], offline)
    assert out[0].status is VulnStatus.NOT_AFFECTED
    assert hits == []  # nothing reached the (mock) network
    assert not any("offline cache" in m for m in ctx.limitations)
