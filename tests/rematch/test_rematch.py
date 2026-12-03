"""Rematch: re-running matching on a stored inventory must equal a fresh scan."""

from __future__ import annotations

import json
import shutil
import threading
from collections.abc import Callable
from dataclasses import fields
from pathlib import Path
from typing import Any

import pytest

from fsbuilder import Spec, Symlink, build_dir
from rematch.images import (
    CLOUD,
    DEBIAN,
    IMAGES,
    OPENVEX,
    comparable,
    frozen_intel,
    frozen_osv,
    http_for,
)
from startup_sbom import __version__
from startup_sbom.context import ScanContext, ScanOptions
from startup_sbom.errors import ScanCancelledError, TargetError
from startup_sbom.models import Binary, Report, Service, SupplyChainInventory
from startup_sbom.net import HttpClient
from startup_sbom.pipeline import ActivityEvent, ProgressEvent, _stage_count, rematch, scan
from startup_sbom.pkgdb.ownership import FileOwnerIndex
from startup_sbom.report import render
from startup_sbom.report.native import load_report
from startup_sbom.rootfs import DetachedRootFS, DirectoryRootFS
from startup_sbom.supplychain import assess, survey

MakeTarget = Callable[[Spec, str], str]
MakeHttp = Callable[..., HttpClient]

INVENTORY_STAGES = {
    "Identifying operating system",
    "Reading package databases",
    "Discovering services",
    "Analysing executables and linked libraries",
    "Inventorying embedded language packages",
    "Analysing supply chain",
}


def _scan(target: str, options: ScanOptions, make_http: MakeHttp, **kw: Any) -> Report:
    return scan(target, options, http=make_http(), strict=True, **kw)


def _rematch(report: Report, options: ScanOptions, make_http: MakeHttp, **kw: Any) -> Report:
    return rematch(report, options, http=make_http(), strict=True, **kw)


# --------------------------------------------------------------------------- the property
@pytest.mark.parametrize("kind", ["dir", "tar"])
@pytest.mark.parametrize("image", sorted(IMAGES))
def test_rematch_of_a_scan_equals_the_scan(
    image: str, kind: str, make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(IMAGES[image], kind), options, make_http)
    again = _rematch(report, options, make_http)
    assert comparable(again) == comparable(report)
    assert again.metadata.scan_id != report.metadata.scan_id
    assert again.inventory is not None
    assert report.inventory is not None
    assert again.inventory.scan_id == report.metadata.scan_id


@pytest.mark.parametrize("image", sorted(IMAGES))
def test_rematch_through_the_json_file_equals_the_scan(
    image: str, tmp_path: Path, make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(IMAGES[image], "dir"), options, make_http)
    path = tmp_path / "report.json"
    path.write_text(render(report, "json"), "utf-8")
    again = _rematch(load_report(path), options, make_http)
    assert comparable(again) == comparable(report)


def test_the_debian_image_exercises_every_assessment_stage(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    """Guard: the property test above is only worth something if this is non-trivial."""
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    assert report.vulnerabilities
    assert report.threats
    assert report.attack_chains
    assert any(v.epss is not None for v in report.vulnerabilities)
    assert any(t.ssvc is not None for t in report.threats)
    assert report.supply_chain.blast_radius
    assert report.supply_chain.nodes
    assert report.inventory is not None
    kinds = {f.kind for f in report.inventory.supply_chain.findings}
    assert {"unmanaged_binary", "insecure_repository", "third_party_repo"} <= kinds
    assert "embedded_language_packages" not in kinds  # derived from the report, not stored
    assert report.inventory.supply_chain.file_owners
    assert report.inventory.supply_chain.vendors


@pytest.mark.parametrize("offline", [True, False])
def test_rematch_is_idempotent(
    offline: bool, make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    options.offline = offline
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    once = _rematch(report, options, make_http)
    twice = _rematch(once, options, make_http)
    assert comparable(twice) == comparable(once) == comparable(report)


def test_rematch_needs_no_target(tmp_path: Path, make_http: MakeHttp, options: ScanOptions) -> None:
    root = build_dir(tmp_path / "gone", DEBIAN)
    report = _scan(f"dir:{root}", options, make_http)
    shutil.rmtree(root)
    assert comparable(_rematch(report, options, make_http)) == comparable(report)


def test_rematch_does_not_modify_its_input(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    before = report.model_dump(mode="json")
    _rematch(report, options, make_http, cancel=None)
    assert report.model_dump(mode="json") == before


# --------------------------------------------------------------------------- identity and VEX
@pytest.fixture
def vex_file(tmp_path: Path) -> Path:
    path = tmp_path / "ops.openvex.json"
    path.write_text(json.dumps(OPENVEX))
    return path


@pytest.mark.parametrize("kind", ["dir", "tar"])
def test_identity_and_vex_rematch_equals_the_scan(
    kind: str,
    tmp_path: Path,
    vex_file: Path,
    make_target: MakeTarget,
    make_http: MakeHttp,
    options: ScanOptions,
) -> None:
    options.vex_files = (vex_file,)
    report = _scan(make_target(CLOUD, kind), options, make_http)
    # guard: identity, the cloud-credential step and a VEX verdict are all in play
    assert report.identity is not None
    assert report.identity.instance_id == "i-0123456789abcdef0"
    cloud = [c for c in report.attack_chains if c.goal == "cloud_credentials"]
    assert cloud
    assert cloud[0].steps[-1].rule == "R13"
    assert all(c.terminal_privilege is not None for c in report.attack_chains)
    silenced = [v for v in report.vulnerabilities if v.status_before_vex is not None]
    assert silenced
    assert silenced[0].vex[0].applied
    assert report.metadata.coverage.vex_sources
    path = tmp_path / "report.json"
    path.write_text(render(report, "json"), "utf-8")
    for stored in (report, load_report(path)):
        assert comparable(_rematch(stored, options, make_http)) == comparable(report)


def test_vex_is_applied_at_rematch_time(
    vex_file: Path, make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    plain = _scan(make_target(CLOUD, "dir"), options, make_http)
    assert all(v.status_before_vex is None for v in plain.vulnerabilities)
    with_vex = ScanOptions(**{**_fields(options), "vex_files": (vex_file,)})
    fresh = _rematch(plain, with_vex, make_http)
    assert any(v.status_before_vex is not None for v in fresh.vulnerabilities)
    assert fresh.metadata.coverage.vex_sources
    # and dropped again when the next rematch no longer passes it
    back = _rematch(fresh, options, make_http)
    assert comparable(back) == comparable(plain)


def test_identity_is_inventory_and_survives_without_the_target(
    tmp_path: Path, make_http: MakeHttp, options: ScanOptions
) -> None:
    root = build_dir(tmp_path / "ec2", CLOUD)
    report = _scan(f"dir:{root}", options, make_http)
    shutil.rmtree(root)
    fresh = _rematch(report, options, make_http)
    assert fresh.identity == report.identity
    assert [c.id for c in fresh.attack_chains] == [c.id for c in report.attack_chains]


def _fields(options: ScanOptions) -> dict[str, Any]:
    return {f.name: getattr(options, f.name) for f in fields(options)}


# --------------------------------------------------------------------------- new intel
def test_new_advisories_show_up_without_rescanning(
    tmp_path: Path, make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    quiet = frozen_osv()
    quiet.index.clear()
    report = scan(make_target(DEBIAN, "dir"), options, http=make_http(frozen_intel(quiet)))
    assert not report.vulnerabilities
    # the next day: OSV query results cached by the scan (6 h) have expired
    later = http_for(tmp_path / "next-day")(frozen_intel())
    fresh = rematch(report, options, http=later, strict=True)
    assert {v.id for v in fresh.vulnerabilities} >= {"CVE-2024-6119"}
    assert fresh.threats
    assert fresh.summary.vulnerabilities > 0
    assert any(b.vulnerabilities for b in fresh.supply_chain.blast_radius)


def test_withdrawn_advisories_and_stale_limitations_disappear(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    broken = frozen_osv()
    broken.fail_batch = True
    report = scan(make_target(DEBIAN, "dir"), options, http=make_http(frozen_intel(broken)))
    assert any("osv" in w.lower() for w in report.warnings)
    fresh = _rematch(report, options, make_http)
    assert not any("osv" in w.lower() for w in fresh.warnings)
    assert not any("not assessed" in m for m in fresh.metadata.coverage.limitations)
    assert fresh.vulnerabilities


def test_matching_options_apply_on_rematch(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    off = ScanOptions(cache_dir=options.cache_dir, vuln_sources=(), eol=False)
    fresh = _rematch(report, off, make_http)
    assert not fresh.vulnerabilities
    assert not fresh.threats
    assert "vulnerability matching disabled" in fresh.metadata.coverage.limitations
    assert fresh.packages == report.packages  # the inventory itself is untouched
    assert fresh.metadata.coverage.vulnerability_sources == []


def test_inventory_warnings_survive_and_matching_ones_are_recomputed(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(IMAGES["hostile"], "dir"), options, make_http)
    assert report.inventory is not None
    assert "duplicate" in " ".join(report.inventory.warnings)
    fresh = _rematch(report, options, make_http)
    assert set(report.inventory.warnings) <= set(fresh.warnings)


# --------------------------------------------------------------------------- bad input
def test_report_without_inventory_is_refused(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    report.inventory = None
    with pytest.raises(TargetError, match="no inventory"):
        rematch(report, options, http=make_http())


def test_inventory_from_another_version_is_used_with_a_warning(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    assert report.inventory is not None
    report.inventory.tool_version = "0.0.1"
    fresh = _rematch(report, options, make_http)
    assert any("startup-sbom 0.0.1" in w and __version__ in w for w in fresh.warnings)
    assert fresh.inventory is not None
    assert fresh.inventory.tool_version == "0.0.1"


def test_hostile_inventory_never_reaches_a_filesystem(make_http: MakeHttp) -> None:
    """Absurd and hostile stored data is only ever used as strings."""
    from startup_sbom.models import ScanMetadata, TargetInfo

    report = Report(
        metadata=ScanMetadata(
            tool_version=__version__,
            scan_id="x",
            started="2026-01-01T00:00:00Z",  # type: ignore[arg-type]
            target=TargetInfo(kind="dir", reference="/nope"),
        ),
        services=[
            Service(id="systemd:x", name="x", init_system="systemd", executables=["/../../x\x00"])  # type: ignore[arg-type]
        ],
        binaries=[Binary(path="/../../x\x00", used_by=["systemd:x", "systemd:ghost"])],
        inventory={  # type: ignore[arg-type]
            "scan_id": "x",
            "started": "2026-01-01T00:00:00Z",
            "tool_version": __version__,
            "supply_chain": {
                "paths": {"/../../x\x00": "/etc/shadow", "": "", "/a": "/a/../../b"},
                "file_owners": {"/etc/shadow": "pkg:ghost/none@1"},
                "vendors": {"pkg:ghost/none@1": "\x1b[31mevil"},
                "findings": [],
            },
        },
    )
    fresh = rematch(report, ScanOptions(offline=True, vuln_sources=()), http=make_http())
    assert fresh.services == report.services
    assert fresh.supply_chain.nodes  # the graph was built from the stored strings


def test_empty_report_with_inventory_rematches(make_http: MakeHttp) -> None:
    from startup_sbom.models import Inventory, ScanMetadata, TargetInfo

    report = Report(
        metadata=ScanMetadata(
            tool_version=__version__,
            scan_id="x",
            started="2026-01-01T00:00:00Z",  # type: ignore[arg-type]
            target=TargetInfo(kind="dir", reference="/nope"),
        ),
        inventory=Inventory(
            scan_id="x",
            started="2026-01-01T00:00:00Z",
            tool_version=__version__,  # type: ignore[arg-type]
        ),
    )
    fresh = rematch(report, ScanOptions(offline=True), http=make_http(), strict=True)
    assert fresh.summary.packages == 0
    assert not fresh.vulnerabilities


# --------------------------------------------------------------------------- stages
def test_rematch_runs_only_the_assessment_stages(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    progress: list[ProgressEvent] = []
    activity: list[ActivityEvent] = []
    _rematch(report, options, make_http, progress=progress.append, activity=activity.append)
    titles = [p.stage for p in progress]
    assert not INVENTORY_STAGES & set(titles)
    assert len(titles) == _stage_count(options, inventory=False) == progress[-1].total
    assert [p.index for p in progress] == list(range(1, len(titles) + 1))
    digests = {e.stage for e in activity if e.kind == "digest"}
    assert set(titles) - {"Explaining results"} <= digests


def test_scan_stage_count_matches_the_stages_run(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    progress: list[ProgressEvent] = []
    _scan(make_target(DEBIAN, "dir"), options, make_http, progress=progress.append)
    assert len(progress) == _stage_count(options) == progress[-1].total
    assert {p.stage for p in progress} >= INVENTORY_STAGES


def test_a_failing_stage_is_isolated(
    monkeypatch: pytest.MonkeyPatch,
    make_target: MakeTarget,
    make_http: MakeHttp,
    options: ScanOptions,
) -> None:
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)

    def boom(*a: object, **k: object) -> None:
        raise RuntimeError("kaboom")

    monkeypatch.setattr("startup_sbom.threat.reverse_vulnerabilities", boom)
    fresh = rematch(report, options, http=make_http())
    assert any("kaboom" in w for w in fresh.warnings)
    assert any("did not complete" in m for m in fresh.metadata.coverage.limitations)
    with pytest.raises(RuntimeError, match="kaboom"):
        rematch(report, options, http=make_http(), strict=True)


def test_rematch_can_be_cancelled(
    make_target: MakeTarget, make_http: MakeHttp, options: ScanOptions
) -> None:
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelledError):
        rematch(report, options, http=make_http(), cancel=cancel)


def test_a_stage_that_reads_the_target_fails_loudly(
    monkeypatch: pytest.MonkeyPatch,
    make_target: MakeTarget,
    make_http: MakeHttp,
    options: ScanOptions,
) -> None:
    """A future stage that touched ``ctx.fs`` would make rematch differ: it must not pass."""
    report = _scan(make_target(DEBIAN, "dir"), options, make_http)

    def peek(report: Report, ctx: ScanContext) -> list[object]:
        ctx.fs.try_read_text("/etc/os-release")
        return []

    monkeypatch.setattr("startup_sbom.threat.reverse_vulnerabilities", peek)
    with pytest.raises(TargetError, match="not available"):
        rematch(report, options, http=make_http(), strict=True)


# --------------------------------------------------------------------------- building blocks
@pytest.mark.parametrize(
    "call",
    [
        lambda fs: fs.read_bytes("/etc/passwd"),
        lambda fs: fs.try_read_text("/etc/passwd"),
        lambda fs: fs.try_stat("/x"),
        lambda fs: fs.try_resolve("/a/b"),
        lambda fs: fs.safe_listdir("/"),
        lambda fs: fs.exists("/"),
        lambda fs: list(fs.walk("/")),
    ],
)
def test_detached_rootfs_refuses_every_read(call: Callable[[DetachedRootFS], object]) -> None:
    with pytest.raises(TargetError):
        call(DetachedRootFS())


def test_running_set_replays_recorded_paths_and_owners(tmp_path: Path) -> None:
    """Symlinked spellings resolved during the scan come back from the record."""
    root = build_dir(
        tmp_path / "r",
        {
            "/bin": Symlink("usr/bin"),
            "/usr/bin/tool": b"\x7fELF",
            "/usr/lib/libx.so.1": b"\x7fELF",
            "/lib": Symlink("usr/lib"),
        },
    )
    fs = DirectoryRootFS(root)
    ctx = ScanContext(fs=fs, options=ScanOptions(offline=True))
    from startup_sbom.models import LibraryLink, ScanMetadata, TargetInfo

    report = Report(
        metadata=ScanMetadata(
            tool_version=__version__,
            scan_id="x",
            started="2026-01-01T00:00:00Z",  # type: ignore[arg-type]
            target=TargetInfo(kind="dir", reference=str(root)),
        ),
        services=[
            Service(
                id="systemd:t",
                name="t",
                init_system="systemd",  # type: ignore[arg-type]
                enabled=True,
                activation=["boot"],  # type: ignore[list-item]
                executables=["/bin/tool"],
            )
        ],
        binaries=[
            Binary(
                path="/bin/tool",
                used_by=["systemd:t"],
                libraries=[LibraryLink(soname="libx.so.1", path="/lib/libx.so.1")],
            )
        ],
    )
    owners = FileOwnerIndex(fs)
    owners.add("pkg:deb/x@1", ["/usr/lib/libx.so.1"])
    inventory, running = survey(report, [], ctx, owners)
    live = assess(report, inventory, ctx, running)
    assert inventory.paths == {"/bin/tool": "/usr/bin/tool", "/lib/libx.so.1": "/usr/lib/libx.so.1"}
    assert inventory.file_owners == {"/usr/lib/libx.so.1": "pkg:deb/x@1"}
    stored = SupplyChainInventory.model_validate_json(inventory.model_dump_json())
    detached = ScanContext(fs=DetachedRootFS(), options=ScanOptions(offline=True))
    assert assess(report, stored, detached) == live


def test_every_scan_option_is_classified() -> None:
    """A new option must be placed: inventory (part of the cache key) or matching."""
    matching_or_runtime = {
        "offline",
        "vuln_sources",
        "nvd_api_key",
        "epss",
        "kev",
        "derivative_fallback",
        "vex_files",
        "vendor_vex",
        "eol",
        "cache_dir",
        "http_timeout",
        "tls",
        "vex_not_affected_unreachable",
        "cvss_impact_gate",
        "max_chains",
        "prefetch_intel",
        "intel_max_cves",
        "intel_max_articles",
        "intel_budget",
        "intel_articles",
        "result_cache",
    }
    names = {f.name for f in fields(ScanOptions)}
    assert names == matching_or_runtime | set(ScanOptions.INVENTORY_OPTIONS)
    assert not matching_or_runtime & set(ScanOptions.INVENTORY_OPTIONS)


def test_inventory_key_tracks_inventory_options_only(tmp_path: Path) -> None:
    base = ScanOptions()
    assert base.inventory_key() == ScanOptions(offline=True, vuln_sources=()).inventory_key()
    assert base.inventory_key() != ScanOptions(language_packages=False).inventory_key()
    assert base.inventory_key() != ScanOptions(platform="linux/arm64").inventory_key()
    timing = tmp_path / "blame.txt"
    timing.write_text("1.000s ssh.service\n")
    first = ScanOptions(boot_timing_file=timing).inventory_key()
    timing.write_text("2.000s ssh.service\n")
    assert ScanOptions(boot_timing_file=timing).inventory_key() != first
    timing.unlink()
    assert ScanOptions(boot_timing_file=timing).inventory_key() not in (first, base.inventory_key())
