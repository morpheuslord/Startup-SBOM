"""Result cache: unchanged archives and images become rematches."""

from __future__ import annotations

import os
import stat
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from fsbuilder import Spec, build_tar
from rematch.images import ALPINE, DEBIAN, comparable
from sources import imgbuild
from startup_sbom import resultcache
from startup_sbom.context import ScanOptions
from startup_sbom.errors import TargetError
from startup_sbom.models import ContainerInfo, Report, TargetInfo
from startup_sbom.net import HttpClient
from startup_sbom.pipeline import ProgressEvent, scan
from startup_sbom.report import render
from startup_sbom.resultcache import MAX_AGE, MAX_ENTRIES, ResultCache
from startup_sbom.rootfs import DetachedRootFS
from startup_sbom.sources import AcquiredTarget, parse_target

MakeTarget = Callable[[Spec, str], str]
MakeHttp = Callable[..., HttpClient]
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")


@pytest.fixture
def cached(options: ScanOptions) -> ScanOptions:
    options.result_cache = True
    return options


@pytest.fixture
def cache(cached: ScanOptions) -> ResultCache:
    return ResultCache.under(cached.cache_dir)


def _scan(
    target: str, options: ScanOptions, make_http: MakeHttp
) -> tuple[Report, list[ProgressEvent]]:
    progress: list[ProgressEvent] = []
    report = scan(target, options, http=make_http(), strict=True, progress=progress.append)
    return report, progress


def _ran_inventory(progress: list[ProgressEvent]) -> bool:
    return any(p.stage == "Reading package databases" for p in progress)


# --------------------------------------------------------------------------- pipeline
@pytest.mark.parametrize("spec", [DEBIAN, ALPINE], ids=["debian", "alpine"])
def test_second_scan_of_the_same_tarball_is_a_rematch(
    spec: Spec,
    make_target: MakeTarget,
    make_http: MakeHttp,
    cached: ScanOptions,
    cache: ResultCache,
) -> None:
    target = make_target(spec, "tar")
    first, progress = _scan(target, cached, make_http)
    assert _ran_inventory(progress)
    assert len(cache.entries()) == 1
    second, progress = _scan(target, cached, make_http)
    assert not _ran_inventory(progress)
    assert comparable(second) == comparable(first)
    assert second.inventory is not None
    assert second.inventory.scan_id == first.metadata.scan_id
    assert second.metadata.scan_id != first.metadata.scan_id


def test_moved_tarball_still_hits_and_reports_its_new_name(
    tmp_path: Path, make_http: MakeHttp, cached: ScanOptions
) -> None:
    a = build_tar(tmp_path / "a.tar", DEBIAN)
    first, _ = _scan(f"tar:{a}", cached, make_http)
    b = a.rename(tmp_path / "b.tar")
    second, progress = _scan(f"tar:{b}", cached, make_http)
    assert not _ran_inventory(progress)
    assert second.metadata.target.reference == f"tar:{b}"
    assert first.metadata.target.reference == f"tar:{a}"


def test_changed_content_is_scanned_again(
    tmp_path: Path, make_http: MakeHttp, cached: ScanOptions, cache: ResultCache
) -> None:
    path = tmp_path / "img.tar"
    build_tar(path, DEBIAN)
    _scan(f"tar:{path}", cached, make_http)
    build_tar(path, {**DEBIAN, "/etc/motd": "changed\n"})
    _, progress = _scan(f"tar:{path}", cached, make_http)
    assert _ran_inventory(progress)
    assert len(cache.entries()) == 2


def test_inventory_options_are_part_of_the_key(
    make_target: MakeTarget, make_http: MakeHttp, cached: ScanOptions
) -> None:
    target = make_target(DEBIAN, "tar")
    _scan(target, cached, make_http)
    cached.language_packages = False
    _, progress = _scan(target, cached, make_http)
    assert _ran_inventory(progress)


def test_matching_options_are_not_part_of_the_key(
    make_target: MakeTarget, make_http: MakeHttp, cached: ScanOptions
) -> None:
    target = make_target(DEBIAN, "tar")
    first, _ = _scan(target, cached, make_http)
    cached.vuln_sources = ()
    second, progress = _scan(target, cached, make_http)
    assert not _ran_inventory(progress)
    assert first.vulnerabilities
    assert not second.vulnerabilities


def test_the_same_file_read_as_another_scheme_is_another_entry(
    tmp_path: Path, make_http: MakeHttp, cached: ScanOptions
) -> None:
    path = imgbuild.write_outer(
        tmp_path / "img.tar", imgbuild.docker_legacy(imgbuild.default_layers())
    )
    _scan(f"docker-archive:{path}", cached, make_http)
    _, progress = _scan(f"tar:{path}", cached, make_http)
    assert _ran_inventory(progress)


def test_directories_are_never_cached(
    make_target: MakeTarget, make_http: MakeHttp, cached: ScanOptions, cache: ResultCache
) -> None:
    target = make_target(DEBIAN, "dir")
    _scan(target, cached, make_http)
    _, progress = _scan(target, cached, make_http)
    assert _ran_inventory(progress)
    assert cache.entries() == []


@pytest.mark.parametrize("compression", [None, "gzip"])
def test_oci_layout_directory_hits_by_manifest_digest(
    compression: str | None,
    tmp_path: Path,
    make_http: MakeHttp,
    cached: ScanOptions,
    cache: ResultCache,
) -> None:
    files = imgbuild.oci_files(
        [("amd64", None, imgbuild.default_layers())], compression=compression
    )
    first_dir = imgbuild.write_dir(tmp_path / "oci1", files)
    first, progress = _scan(f"oci-dir:{first_dir}", cached, make_http)
    assert _ran_inventory(progress)
    assert first.metadata.target.digest
    copy = imgbuild.write_dir(tmp_path / "oci2", files)  # same image, another place
    second, progress = _scan(f"oci-dir:{copy}", cached, make_http)
    assert not _ran_inventory(progress)
    assert second.metadata.target.reference == f"oci-dir:{copy}"
    assert comparable(second)["packages"] == comparable(first)["packages"]
    assert len(cache.entries()) == 1


def test_partial_inventory_is_not_stored(
    monkeypatch: pytest.MonkeyPatch,
    make_target: MakeTarget,
    make_http: MakeHttp,
    cached: ScanOptions,
    cache: ResultCache,
) -> None:
    def broken(*a: object, **k: object) -> None:
        raise RuntimeError("database exploded")

    monkeypatch.setattr("startup_sbom.pkgdb.read_all", broken)
    target = make_target(DEBIAN, "tar")
    report = scan(target, cached, http=make_http())  # not strict: the stage fails softly
    assert any("database exploded" in w for w in report.warnings)
    assert cache.entries() == []
    with pytest.raises(RuntimeError):
        scan(target, cached, http=make_http(), strict=True)
    assert cache.entries() == []


def test_a_failed_matching_stage_still_stores_the_inventory(
    monkeypatch: pytest.MonkeyPatch,
    make_target: MakeTarget,
    make_http: MakeHttp,
    cached: ScanOptions,
    cache: ResultCache,
) -> None:
    def broken(*a: object, **k: object) -> None:
        raise RuntimeError("chains exploded")

    monkeypatch.setattr("startup_sbom.threat.build_attack_chains", broken)
    scan(make_target(DEBIAN, "tar"), cached, http=make_http())
    assert len(cache.entries()) == 1


def test_no_cache_without_the_option(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    target = make_target(DEBIAN, "tar")
    scan(target, options, http=make_http())
    assert options.cache_dir is not None
    assert not (options.cache_dir / resultcache.RESULTS_DIR).exists()


def test_a_tampered_entry_is_ignored_and_replaced(
    make_target: MakeTarget, make_http: MakeHttp, cached: ScanOptions, cache: ResultCache
) -> None:
    target = make_target(DEBIAN, "tar")
    _scan(target, cached, make_http)
    ((_, path),) = cache.entries()
    path.write_text('{"metadata": "garbage"}')
    _, progress = _scan(target, cached, make_http)
    assert _ran_inventory(progress)
    assert cache.load(path.stem) is not None


# --------------------------------------------------------------------------- the store
def _report(make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions) -> Report:
    return scan(make_target(DEBIAN, "dir"), options, http=make_http(), strict=True)


def test_key_depends_on_kind_digest_version_and_inventory_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opts = ScanOptions()
    key = ResultCache.key("tar", "sha256:aa", opts)
    assert key is not None
    assert len(key) == 64
    assert ResultCache.key("tar", "sha256:aa", ScanOptions(offline=True)) == key
    assert ResultCache.key("oci-dir", "sha256:aa", opts) != key
    assert ResultCache.key("tar", "sha256:bb", opts) != key
    assert ResultCache.key("tar", "sha256:aa", ScanOptions(link_analysis=False)) != key
    monkeypatch.setattr(resultcache, "__version__", "99.0.0")
    assert ResultCache.key("tar", "sha256:aa", opts) != key
    assert ResultCache.key("tar", None, opts) is None
    assert ResultCache.key("tar", "", opts) is None


@pytest.mark.parametrize("bad", ["", "../../etc/passwd", "A" * 64, "0" * 63, "0" * 64 + "\n"])
def test_path_refuses_anything_but_a_key(bad: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not a result-cache key"):
        ResultCache(tmp_path).path(bad)


@posix_only
def test_store_and_load_round_trip_owner_only(
    tmp_path: Path, make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _report(make_target, make_http, options)
    store = ResultCache(tmp_path / "results")
    path = store.store("a" * 64, report)
    assert path is not None
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "results").stat().st_mode) == 0o700
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    loaded = store.load("a" * 64)
    assert loaded is not None
    assert comparable(loaded) == comparable(report)


def test_load_misses(
    tmp_path: Path, make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    store = ResultCache(tmp_path)
    key = "b" * 64
    assert store.load(key) is None  # absent
    store.path(key).parent.mkdir(parents=True)
    store.path(key).mkdir()
    assert store.load(key) is None  # a directory
    store.path(key).rmdir()
    store.path(key).write_bytes(b"\xff\xfe not json")
    assert store.load(key) is None
    report = _report(make_target, make_http, options)
    old = report.model_copy(deep=True)
    old.inventory = None
    store.path(key).write_text(render(old, "json"))
    assert store.load(key) is None  # no inventory
    other = report.model_copy(deep=True)
    assert other.inventory is not None
    other.inventory.tool_version = "0.0.1"
    store.path(key).write_text(render(other, "json"))
    assert store.load(key) is None  # another tool version
    head = render(report, "json").replace('"schema_version": "2.', '"schema_version": "9.', 1)
    store.path(key).write_text(head)
    assert store.load(key) is None  # another schema major


def test_store_never_raises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    make_target: MakeTarget,
    make_http: MakeHttp,
    options: ScanOptions,
) -> None:
    report = _report(make_target, make_http, options)
    blocker = tmp_path / "file"
    blocker.write_text("not a directory")
    warned: list[str] = []
    monkeypatch.setattr(resultcache.log, "warning", lambda msg, *a: warned.append(msg % a))
    assert ResultCache(blocker).store("c" * 64, report) is None
    assert any("could not store" in w for w in warned)
    bare = report.model_copy(deep=True)
    bare.inventory = None
    assert ResultCache(tmp_path / "r").store("c" * 64, bare) is None  # nothing to re-use


def _fill(store: ResultCache, count: int, now: float, step: float) -> list[Path]:
    paths = []
    for i in range(count):
        path = store.path(f"{i:064x}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")
        os.utime(path, (now - i * step, now - i * step))
        paths.append(path)
    return paths


def test_prune_drops_old_entries(tmp_path: Path) -> None:
    store = ResultCache(tmp_path)
    now = time.time()
    paths = _fill(store, 3, now, MAX_AGE * 0.6)  # ages 0, 0.6, 1.2 x MAX_AGE
    assert store.prune(now) == 1
    assert [p.exists() for p in paths] == [True, True, False]


def test_prune_caps_the_number_of_entries(tmp_path: Path) -> None:
    store = ResultCache(tmp_path)
    now = time.time()
    paths = _fill(store, MAX_ENTRIES + 3, now, 1.0)
    assert store.prune(now) == 3
    assert all(p.exists() for p in paths[:MAX_ENTRIES])
    assert not any(p.exists() for p in paths[MAX_ENTRIES:])


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges")
def test_prune_only_touches_its_own_regular_files(tmp_path: Path) -> None:
    store = ResultCache(tmp_path / "results")
    old = time.time() - 2 * MAX_AGE
    victim = tmp_path / "precious.json"
    victim.write_text("keep me")
    os.utime(victim, (old, old))
    shard = store.root / "ab"
    shard.mkdir(parents=True)
    (shard / ("a" * 64 + ".json")).symlink_to(victim)
    stray = shard / "notes.txt"
    stray.write_text("x")
    os.utime(stray, (old, old))
    (store.root / "cd").symlink_to(tmp_path, target_is_directory=True)
    assert store.prune() == 0
    assert victim.read_text() == "keep me"
    assert stray.exists()


def test_prune_and_entries_on_a_missing_cache(tmp_path: Path) -> None:
    store = ResultCache(tmp_path / "never-created")
    assert store.entries() == []
    assert store.prune() == 0


# --------------------------------------------------------------------------- identities
def test_content_digest_only_for_archive_files(tmp_path: Path) -> None:
    tar = build_tar(tmp_path / "x.tar", {"/etc/os-release": "ID=alpine\n"})
    digest = parse_target(f"tar:{tar}").content_digest()
    assert digest is not None
    assert digest.startswith("sha256:")
    assert parse_target(str(tar)).content_digest() == digest  # auto-detected archive
    assert parse_target(f"dir:{tmp_path}").content_digest() is None
    assert parse_target("host:").content_digest() is None
    assert parse_target("docker:nginx").content_digest() is None
    oci = imgbuild.write_dir(tmp_path / "oci", imgbuild.oci_files([("amd64", None, [])]))
    assert parse_target(f"oci-dir:{oci}").content_digest() is None


@posix_only
def test_content_digest_of_an_unreadable_file(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    tar = build_tar(tmp_path / "x.tar", {"/etc/os-release": "ID=alpine\n"})
    spec = parse_target(f"tar:{tar}")
    tar.chmod(0)
    try:
        with pytest.raises(TargetError, match="cannot read"):
            spec.content_digest()
    finally:
        tar.chmod(0o644)


@pytest.mark.parametrize(
    ("container", "expected"),
    [
        (None, None),
        (ContainerInfo(kind="image"), "sha256:img"),
        (ContainerInfo(kind="container"), None),  # a running container has its own layer
    ],
)
def test_image_digest_only_for_images(
    container: ContainerInfo | None, expected: str | None
) -> None:
    acquired = AcquiredTarget(
        DetachedRootFS(),
        TargetInfo(kind="docker-archive", reference="x", digest="sha256:img"),
        container,
    )
    assert acquired.image_digest == expected
