"""Pins, Docker argument building, measurement, result files and the rendered page."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest
from bench.config import PINS_PATH, ImageSpec, PackageDb, Pins, ToolImage
from bench.docker import ContainerSpec, Docker, Mount
from bench.labels import LabelSheet
from bench.measure import HostProcess, Measurement, PeakRssSampler
from bench.metrics import FindingSummary, KevRecall, Overlap, PackageRef, PackageSet
from bench.render import MarkdownReport
from bench.results import ImageResult, ResultStore, RunSummary, ToolInfo, ToolRun
from pydantic import ValidationError

D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64


def image(name: str, **kw: object) -> ImageSpec:
    kw.setdefault("pkgdb", PackageDb.DPKG)
    return ImageSpec(name=name, ref=f"{name}:1", digest=D1, **kw)  # type: ignore[arg-type]


def make_pins(*images: ImageSpec) -> Pins:
    return Pins(
        resolved="2026-12-03",
        trivy=ToolImage(ref="aquasec/trivy:0.77.0", digest=D1),
        grype=ToolImage(ref="anchore/grype:v0.122.1", digest=D2),
        images=list(images) or [image("debian")],
    )


# --------------------------------------------------------------------------- pins
def test_committed_pins_load_and_cover_the_brief() -> None:
    pins = Pins.load(PINS_PATH)
    refs = " ".join(i.ref for i in pins.images)
    for wanted in (
        "debian:12", "ubuntu:24.04", "ubi9", "rockylinux:9", "amazonlinux:2023",
        "alpine:3.20", "distroless", "wolfi-base", "nginx", "postgres",
        "python:3.12-slim", "node:22-slim", "redis",
    ):  # fmt: skip
        assert wanted in refs
    assert pins.platform == "linux/amd64"
    assert all("@sha256:" in i.pinned for i in [*pins.images, pins.trivy, pins.grype])


def test_pins_reject_bad_input() -> None:
    with pytest.raises(ValidationError, match="unique"):
        make_pins(image("a"), image("a"))
    with pytest.raises(ValidationError, match="helper"):
        make_pins(image("d", pkgdb=PackageDb.DPKG_STATUS_D, helper="nope"))
    with pytest.raises(ValidationError):
        ToolImage(ref="x", digest="sha256:short")
    with pytest.raises(ValidationError):
        image("Bad Name")
    with pytest.raises(ValidationError):
        Pins.model_validate({"resolved": "x", "trivy": {}, "grype": {}, "images": [], "x": 1})


def test_pins_select_and_save_round_trip(tmp_path: Path) -> None:
    pins = make_pins(image("a"), image("b"), image("c"))
    assert [i.name for i in pins.select(["c", "a"])] == ["c", "a"]
    assert [i.name for i in pins.select(None)] == ["a", "b", "c"]
    with pytest.raises(KeyError):
        pins.select(["zzz"])
    path = tmp_path / "pins.json"
    pins.save(path)
    assert Pins.load(path) == pins


class FakeDocker(Docker):
    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []

    def resolve_digest(self, ref: str) -> str:
        self.asked.append(ref)
        return D2


def test_refresh_resolves_images_and_only_optionally_tools() -> None:
    docker = FakeDocker()
    pins = make_pins(image("a"))
    fresh = pins.refreshed(docker)
    assert fresh.images[0].digest == D2
    assert fresh.trivy.digest == D1  # scanner digests stay unless asked
    assert docker.asked == ["a:1"]
    assert pins.refreshed(docker, tools=True).trivy.digest == D2
    assert fresh.resolved == datetime.now(UTC).date().isoformat()


# --------------------------------------------------------------------------- docker
def test_mount_and_container_options() -> None:
    assert Mount("/a", "/b").arg() == "type=bind,source=/a,target=/b"
    assert Mount("/a", "/b", read_only=True).arg().endswith(",readonly")
    spec = ContainerSpec(
        image="img",
        args=["x"],
        mounts=[Mount("/a", "/b")],
        env={"B": "2", "A": "1"},
        entrypoint="sh",
        user="1000:1000",
    )
    opts = spec.options("linux/amd64")
    assert opts[:4] == ["--platform", "linux/amd64", "--network", "none"]
    assert opts[opts.index("--env") + 1] == "A=1"  # sorted, stable argv
    assert opts[opts.index("--entrypoint") :][:2] == ["--entrypoint", "sh"]
    assert "--user" in opts
    bare = ContainerSpec(image="img").options("linux/arm64")
    assert "--entrypoint" not in bare
    assert "--user" not in bare


@pytest.mark.parametrize(
    ("started", "finished", "seconds"),
    [
        ("2026-12-03T06:18:23.736979386Z", "2026-12-03T06:18:25.236979999Z", 1.5),
        ("2026-12-03T06:18:23Z", "2026-12-03T06:18:24Z", 1.0),
        ("2026-12-03T06:18:23.5Z", "2026-12-03T06:18:23.5Z", 0.0),
    ],
)
def test_docker_elapsed(started: str, finished: str, seconds: float) -> None:
    assert Docker.elapsed(started, finished) == pytest.approx(seconds, abs=1e-5)


def test_docker_missing_binary_raises_docker_error() -> None:
    from bench.docker import DockerError

    with pytest.raises(DockerError):
        Docker(binary="/nonexistent/docker-binary").version()


# --------------------------------------------------------------------------- measure
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Name:\tx\nVmHWM:\t  932 kB\nVmRSS:\t 900 kB\n", 932),
        ("Name:\tzombie\nState:\tZ\n", None),
        ("VmHWM:\n", None),
        ("VmHWM:\tlots kB\n", None),
        ("", None),
    ],
)
def test_parse_hwm(text: str, expected: int | None) -> None:
    assert PeakRssSampler.parse_hwm(text) == expected


def test_sampler_of_a_missing_process_reports_nothing() -> None:
    sampler = PeakRssSampler(pid=2**22 + 7, interval=0.01)
    sampler.start()
    assert sampler.finish() is None


def wait_for(check: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)


def test_sampler_keeps_the_last_reading_across_exec(tmp_path: Path) -> None:
    status = tmp_path / "status"
    status.write_text("VmHWM:\t 500000 kB\n", encoding="utf-8")
    sampler = PeakRssSampler(pid=0, interval=0.005)
    sampler.status = status
    sampler.start()
    wait_for(lambda: sampler.peak_kb == 500000)
    status.write_text("VmHWM:\t 2048 kB\n", encoding="utf-8")  # exec: a fresh, lower mark
    wait_for(lambda: sampler.peak_kb == 2048)
    status.write_text("State:\tZ (zombie)\n", encoding="utf-8")  # no VmHWM: keep the last
    time.sleep(0.05)
    for _ in range(200):  # Windows refuses to delete a file the sampler has open: retry
        try:
            status.unlink()  # gone: the thread stops on its own
            break
        except PermissionError:
            time.sleep(0.005)
    sampler.join(timeout=5)
    assert not sampler.is_alive()
    assert sampler.finish() == 2.0


@pytest.mark.skipif(sys.platform != "linux", reason="the harness measures on Linux only")
def test_host_process_measures_a_real_child(tmp_path: Path) -> None:
    log = tmp_path / "out.log"
    code = "import sys, time; b = bytearray(64 * 2**20); print('hi'); time.sleep(0.4); sys.exit(3)"
    m = HostProcess([sys.executable, "-c", code], {"BENCH_TEST": "1"}).run(log)
    assert m.exit_code == 3
    assert m.peak_rss_mb is not None
    assert m.peak_rss_mb >= 64
    assert m.runtime_s >= 0.4
    assert "hi" in log.read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform != "linux", reason="the harness measures on Linux only")
def test_host_process_does_not_report_the_harness_memory(tmp_path: Path) -> None:
    ballast = bytearray(256 * 2**20)  # make this (parent) process clearly bigger
    ballast[::4096] = b"x" * len(ballast[::4096])  # touch every page so it is resident
    code = "import time; time.sleep(0.4)"
    m = HostProcess([sys.executable, "-c", code]).run(tmp_path / "out.log")
    assert m.exit_code == 0
    assert m.peak_rss_mb is not None
    assert m.peak_rss_mb < 128
    del ballast


@pytest.mark.skipif(sys.platform != "linux", reason="the harness measures on Linux only")
def test_host_process_that_cannot_start(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        HostProcess([str(tmp_path / "missing-binary")]).run(tmp_path / "out.log")


# --------------------------------------------------------------------------- results
def summary(date: str = "2026-12-03", images: list[str] | None = None) -> RunSummary:
    now = datetime(2026, 12, 3, tzinfo=UTC)
    return RunSummary(
        date=date,
        started=now,
        finished=now,
        platform="linux/amd64",
        pins_resolved="2026-12-03",
        host={"os": "Linux", "cpus": "4", "memory_gib": "16", "docker": "29", "ci": "local"},
        tools={
            "startup-sbom": ToolInfo(version="2.0.6", source="git abc"),
            "trivy": ToolInfo(version="0.77.0", source="aquasec/trivy@sha256:x"),
        },
        intel={"trivy": {"vulnerability_db": {"Version": 2}}, "startup-sbom": {"feeds": {}}},
        kev_catalog="2026.11.30",
        kev_entries=1810,
        images=images or ["one"],
        labels_per_tool=5,
    )


def result(name: str = "one") -> ImageResult:
    truth = PackageSet([PackageRef.of("a", "1"), PackageRef.of("b", "1")])
    measured = Measurement(runtime_s=1.5, peak_rss_mb=100.0, exit_code=0, method="test")
    keys = {"startup-sbom": frozenset({"CVE-1"}), "trivy": frozenset({"CVE-1", "CVE-2"})}
    return ImageResult(
        name=name,
        ref=f"{name}:1",
        digest=D1,
        pkgdb="dpkg",
        truth_packages=2,
        tools={
            "startup-sbom": ToolRun(
                tool="startup-sbom",
                packages=truth.compare(PackageSet([PackageRef.of("a", "1")])),
                findings=FindingSummary(raw_matches=1, unique_vulns=1, by_severity={"high": 1}),
                measurement=measured,
                cold_measurement=measured,
                language_vs_others=PackageSet([PackageRef.of("yarn", "1")]).compare(PackageSet()),
            ),
            "trivy": ToolRun(tool="trivy", packages=truth.compare(truth), measurement=measured),
            "grype": ToolRun(tool="grype", error="docker run: boom | pipe\nsecond line"),
        },
        overlap=Overlap.compute(keys),
        kev=KevRecall.compute("startup-sbom", keys, frozenset({"CVE-2"})),
    )


def test_store_round_trip_and_latest(tmp_path: Path) -> None:
    store = ResultStore(tmp_path)
    with pytest.raises(FileNotFoundError):
        store.latest()
    store.save_image("2026-11-01", result("one"))  # no summary: not a finished run
    store.save_summary(summary("2026-12-03", ["two", "one"]))
    store.save_image("2026-12-03", result("one"))
    store.save_image("2026-12-03", result("two"))
    store.save_image("2026-12-03", result("extra"))
    assert store.latest() == "2026-12-03"
    loaded, images = store.load("2026-12-03")
    assert loaded == summary("2026-12-03", ["two", "one"])
    assert [i.name for i in images] == ["two", "one", "extra"]
    assert images[1] == result("one")
    assert store.labels("2026-12-03") is None
    assert store.notes("2026-12-03") is None


def test_store_merges_labels_and_image_lists(tmp_path: Path) -> None:
    store = ResultStore(tmp_path)
    store.save_labels("d", LabelSheet([{"image": "one", "tool": "ss", "label": "fp"}]))
    store.save_labels(
        "d",
        LabelSheet([{"image": "one", "tool": "ss", "label": ""}, {"image": "two", "tool": "ss"}]),
    )
    rows = store.labels("d").rows  # type: ignore[union-attr]
    assert [(r["image"], r["label"]) for r in rows] == [("one", "fp"), ("two", "")]
    assert store.merged_images("d", ["a"]) == ["a"]
    store.save_summary(summary("d", ["one", "two"]))
    assert store.merged_images("d", ["two", "three"]) == ["one", "two", "three"]


# --------------------------------------------------------------------------- render
def test_render_page(tmp_path: Path) -> None:
    store = ResultStore(tmp_path)
    store.save_summary(summary())
    store.save_image("2026-12-03", result())
    (store.run_dir("2026-12-03") / "notes.md").write_text("Hand-written notes.\n", "utf-8")
    page = MarkdownReport.from_store(store, "2026-12-03").render()
    assert page.startswith("# Benchmark\n")
    assert "](design/benchmark.md)" in page
    assert "| one | 2 | 50.0% | 100.0% | – |" in page  # recall per tool, grype failed
    assert "- **one**: 1 reported in the package DB but not by Startup-SBOM (`b`); 0 with" in page
    assert "- **one**: 1 reported by Trivy or Grype but not by Startup-SBOM (`yarn`)" in page
    assert "## Analysis\n\nHand-written notes." in page
    assert "- one: grype: docker run: boom \\| pipe" not in page  # errors are list items
    assert "- one: grype: docker run: boom | pipe" in page
    assert "second line" not in page
    assert "| one | 1 | 0 | ░░░░░░░░░░ 0.0% | CVE-2 | none |" in page  # KEV row
    assert "not labelled yet" in page


def test_render_with_labels_and_no_problems(tmp_path: Path) -> None:
    clean = result().model_copy(
        update={"tools": {k: v for k, v in result().tools.items() if k != "grype"}}
    )
    labels = LabelSheet([{"tool": "trivy", "label": "fp"}, {"tool": "trivy", "label": "tp"}])
    page = MarkdownReport(summary(), [clean], labels).render()
    assert "## Errors" not in page
    assert "## Analysis" not in page
    assert "| trivy | 2 | 1 | 1 | 0 | 0 | █████░░░░░ 50.0% |" in page


def test_render_with_no_images() -> None:
    page = MarkdownReport(summary(images=["x"]), []).render()
    assert "## Summary" in page
    assert "- none: every package-DB entry" in page
    assert "- none\n" in page


@pytest.mark.parametrize(
    ("value", "width", "expected"),
    [
        (None, 10, "–"),
        (0.0, 10, "░░░░░░░░░░ 0.0%"),
        (1.0, 4, "████ 100.0%"),
        (1.7, 4, "████ 170.0%"),
        (-1.0, 2, "░░ -100.0%"),
        (0.5, 0, "50.0%"),
    ],
)
def test_bar(value: float | None, width: int, expected: str) -> None:
    assert MarkdownReport.bar(value, width) == expected


def test_table_escapes_cells() -> None:
    rows = MarkdownReport.table(["a", "b"], [["x|y", None], ["line\nbreak", 3]])
    assert rows[2] == "| x\\|y | – |"
    assert rows[3] == "| line break | 3 |"
