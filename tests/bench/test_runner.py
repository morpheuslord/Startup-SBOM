"""The orchestration, with Docker and the scanners replaced by fakes."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
from bench.config import ImageSpec, PackageDb, Pins, ToolImage
from bench.docker import ContainerSpec, Docker, DockerError
from bench.measure import Measurement
from bench.metrics import Finding, FindingSet, PackageRef, PackageSet, vuln_keys
from bench.render import MarkdownReport
from bench.results import ResultStore
from bench.runner import BenchRunner
from bench.scanners import Scanner, ScanOutcome, Workspace

DIGEST = "sha256:" + "c" * 64
OK = Measurement(runtime_s=1.0, peak_rss_mb=10.0, exit_code=0, method="fake")


class FakeDocker(Docker):
    """Records calls; ``run`` answers the ground-truth probe."""

    def __init__(self, probe: str | Exception) -> None:
        super().__init__()
        self.probe = probe
        self.pulled: list[str] = []

    def pull(self, ref: str) -> None:
        self.pulled.append(ref)

    def save(self, ref: str, dest: Path) -> None:
        dest.write_bytes(b"not really a tar")

    def image_id(self, ref: str) -> str:
        return "sha256:image-id"

    def version(self) -> str:
        return "29.fake"

    def run(self, spec: ContainerSpec, timeout: float = 600) -> str:
        if isinstance(self.probe, Exception):
            raise self.probe
        return self.probe


class FakeScanner(Scanner):
    def __init__(self, name: str, result: ScanOutcome | Exception) -> None:
        self.name = name  # type: ignore[misc]
        self.result = result

    def prepare(self) -> None:
        raise AssertionError("prepare must not run with prepare=False")

    def version(self) -> str:
        return "0.fake"

    def snapshot(self) -> dict[str, Any]:
        return {"db": "fake"}

    def scan(self, image: ImageSpec) -> ScanOutcome:
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def outcome(
    tool: str,
    packages: list[str],
    language: list[str],
    vulns: list[str],
    measurement: Measurement = OK,
) -> ScanOutcome:
    return ScanOutcome(
        packages=PackageSet(PackageRef.of(p, "1") for p in packages),
        language=PackageSet(PackageRef.of(p, "1", fold=True) for p in language),
        findings=FindingSet(tool, (Finding(tool, "a", "1", v, vuln_keys(v)) for v in vulns)),
        measurement=measurement,
    )


def runner(tmp_path: Path, probe: str | Exception, *scanners: FakeScanner) -> BenchRunner:
    pins = Pins(
        resolved="2026-12-03",
        trivy=ToolImage(ref="aquasec/trivy:0", digest=DIGEST),
        grype=ToolImage(ref="anchore/grype:v0", digest=DIGEST),
        images=[ImageSpec(name="img", ref="img:1", digest=DIGEST, pkgdb=PackageDb.DPKG)],
    )
    r = BenchRunner(
        pins,
        Workspace(tmp_path / "work"),
        ResultStore(tmp_path / "results"),
        FakeDocker(probe),
        prepare=False,
    )
    r.scanners = list(scanners)
    r.workspace.prepare(pins.images)
    return r


TRUTH = "a\t1\tii \nb\t1\tii \n"
KEV = frozenset({"CVE-2024-22222"})


def test_run_image_compares_every_tool(tmp_path: Path) -> None:
    r = runner(
        tmp_path,
        TRUTH,
        FakeScanner("startup-sbom", outcome("startup-sbom", ["a"], ["Py_X"], ["CVE-2024-11111"])),
        FakeScanner(
            "trivy",
            outcome("trivy", ["a", "b"], ["py-x", "yarn"], ["CVE-2024-11111", "CVE-2024-22222"]),
        ),
        FakeScanner("grype", DockerError("docker run: grype exploded")),
    )
    image = r.pins.images[0]
    result, sets = r.run_image(image, KEV)
    assert result.truth_packages == 2
    assert result.image_id == "sha256:image-id"
    ss, trivy, grype = (result.tools[t] for t in ("startup-sbom", "trivy", "grype"))
    assert grype.error == "docker run: grype exploded"
    assert ss.packages is not None
    assert ss.packages.missing_names == ["b"]
    assert trivy.packages is not None
    assert trivy.packages.recall == 1.0
    assert ss.language_vs_others is not None
    assert ss.language_vs_others.missing_names == ["yarn"]  # Py_X folds into py-x
    assert trivy.language_vs_others is None
    assert trivy.kev_vulns == ["CVE-2024-22222"]
    assert result.overlap is not None
    assert result.overlap.tools == ["startup-sbom", "trivy"]
    assert result.kev is not None
    assert result.kev.missed == ["CVE-2024-22222"]
    assert set(sets) == {"startup-sbom", "trivy"}
    assert not r.workspace.archive(image).exists()  # archives are not kept by default


def test_ground_truth_failure_is_recorded_not_raised(tmp_path: Path) -> None:
    r = runner(
        tmp_path,
        DockerError("dpkg-query: not found"),
        FakeScanner("startup-sbom", outcome("startup-sbom", ["a"], [], [])),
    )
    result, _ = r.run_image(r.pins.images[0], KEV)
    assert result.truth_packages is None
    assert result.truth_error == "dpkg-query: not found"
    assert result.tools["startup-sbom"].packages is None
    assert result.overlap is None  # one tool: nothing to overlap
    assert result.kev is None


def test_nonzero_exit_and_every_tool_failing(tmp_path: Path) -> None:
    failed = Measurement(runtime_s=0.1, exit_code=2, method="fake")
    r = runner(
        tmp_path,
        TRUTH,
        FakeScanner("startup-sbom", outcome("startup-sbom", [], [], [], failed)),
        FakeScanner("trivy", OSError("no output file")),
        FakeScanner("grype", ValueError("bad json")),
    )
    result, sets = r.run_image(r.pins.images[0], frozenset())
    assert result.tools["startup-sbom"].error == "exit code 2"
    assert result.tools["trivy"].error == "no output file"
    assert result.tools["grype"].error == "bad json"
    assert list(sets) == ["startup-sbom"]


def test_unexpected_errors_are_not_swallowed(tmp_path: Path) -> None:
    r = runner(tmp_path, TRUTH, FakeScanner("trivy", RuntimeError("bug in the harness")))
    with pytest.raises(RuntimeError):
        r.run_image(r.pins.images[0], frozenset())


@pytest.mark.skipif(sys.platform == "win32", reason="the harness runs on Linux")
def test_full_run_writes_results_labels_and_a_page(tmp_path: Path) -> None:
    r = runner(
        tmp_path,
        TRUTH,
        FakeScanner("startup-sbom", outcome("startup-sbom", ["a", "b"], [], ["CVE-2024-11111"])),
        FakeScanner("trivy", outcome("trivy", ["a", "b"], [], ["CVE-2024-11111"])),
    )
    date = r.run(r.pins.images, date="2026-12-03")
    assert date == "2026-12-03"
    summary, images = r.store.load(date)
    assert summary.images == ["img"]
    assert summary.kev_entries == 0  # empty cache, prepare off: no catalog, recorded as such
    assert summary.tools["trivy"].version == "0.fake"
    assert summary.host["docker"] == "29.fake"
    assert summary.intel == {"startup-sbom": {"db": "fake"}, "trivy": {"db": "fake"}}
    assert images[0].tools["startup-sbom"].packages.recall == 1.0  # type: ignore[union-attr]
    labels = r.store.labels(date)
    assert labels is not None
    assert {row["tool"] for row in labels.rows} == {"startup-sbom", "trivy"}
    page = MarkdownReport.from_store(r.store, date).render()
    assert "| img | 2 | 100.0% | 100.0% | – |" in page
