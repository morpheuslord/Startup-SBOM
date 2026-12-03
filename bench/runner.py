"""Runs the benchmark: every pinned image through every scanner, on the same day."""

from __future__ import annotations

import logging
import os
import platform
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from bench.config import ImageSpec, Pins
from bench.docker import Docker, DockerError
from bench.groundtruth import PROBES
from bench.labels import LabelSheet
from bench.metrics import FindingSet, KevRecall, Overlap, PackageSet, TriageSummary
from bench.results import ImageResult, ResultStore, RunSummary, ToolInfo, ToolRun
from bench.scanners import (
    ContainerScanner,
    GrypeScanner,
    Scanner,
    ScanOutcome,
    StartupSbomScanner,
    TrivyScanner,
    Workspace,
)
from startup_sbom.errors import NetworkError
from startup_sbom.net import HttpClient
from startup_sbom.vulns.kev import KevCatalog, load_kev

log = logging.getLogger("bench")

SUBJECT = StartupSbomScanner.name
#: Failures that end one tool's run on one image without stopping the benchmark.
TOOL_ERRORS = (DockerError, OSError, ValueError, KeyError)


class BenchRunner:
    """Pulls, saves, probes and scans each image; writes the result files."""

    def __init__(
        self,
        pins: Pins,
        workspace: Workspace,
        store: ResultStore,
        docker: Docker | None = None,
        *,
        labels_per_tool: int = 5,
        keep_archives: bool = False,
        prepare: bool = True,
    ) -> None:
        self.pins = pins
        self.workspace = workspace
        self.store = store
        self.docker = docker or Docker(pins.platform)
        self.labels_per_tool = labels_per_tool
        self.keep_archives = keep_archives
        self.prepare = prepare
        self.scanners: list[Scanner] = [
            cls(self.docker, pins, workspace)
            for cls in (StartupSbomScanner, TrivyScanner, GrypeScanner)
        ]

    def run(self, images: list[ImageSpec], date: str | None = None) -> str:
        """Benchmark ``images``; returns the result date (directory name)."""
        started = datetime.now(UTC)
        date = date or started.date().isoformat()
        self.workspace.prepare(images)
        for scanner in self.scanners:
            if isinstance(scanner, ContainerScanner):
                self.docker.pull(scanner.tool.pinned)
            if self.prepare:
                log.info("refreshing %s intelligence", scanner.name)
                scanner.prepare()
        kev = self._kev()
        sheet = LabelSheet()
        for image in images:
            log.info("benchmarking %s", image.name)
            result, sets = self.run_image(image, frozenset(kev.entries))
            self.store.save_image(date, result)
            sheet.extend(LabelSheet.sample(image.name, sets, self.labels_per_tool, seed=date))
        self.store.save_labels(date, sheet)
        self.store.save_summary(
            RunSummary(
                date=date,
                started=started,
                finished=datetime.now(UTC),
                platform=self.pins.platform,
                pins_resolved=self.pins.resolved,
                host=self._host(),
                tools={
                    s.name: ToolInfo(version=s.version(), source=self._source(s))
                    for s in self.scanners
                },
                intel={s.name: s.snapshot() for s in self.scanners},
                kev_catalog=kev.version,
                kev_entries=len(kev.entries),
                images=self.store.merged_images(date, [i.name for i in images]),
                labels_per_tool=self.labels_per_tool,
            )
        )
        return date

    def run_image(
        self, image: ImageSpec, kev: frozenset[str]
    ) -> tuple[ImageResult, dict[str, FindingSet]]:
        self.docker.pull(image.pinned)
        if image.helper is not None:
            self.docker.pull(self.pins.image(image.helper).pinned)
        archive = self.workspace.archive(image)
        self.docker.save(image.pinned, archive)
        result = ImageResult(
            name=image.name,
            ref=image.ref,
            digest=image.digest,
            image_id=self.docker.image_id(image.pinned),
            pkgdb=image.pkgdb.value,
        )
        truth: PackageSet | None = None
        try:
            truth = PROBES[image.pkgdb].collect(self.docker, image, self.pins)
            result.truth_packages = len(truth)
        except TOOL_ERRORS as exc:
            result.truth_error = str(exc)
        outcomes: dict[str, ScanOutcome] = {}
        for scanner in self.scanners:
            try:
                outcomes[scanner.name] = scanner.scan(image)
            except TOOL_ERRORS as exc:
                log.warning("%s failed on %s: %s", scanner.name, image.name, exc)
                result.tools[scanner.name] = ToolRun(tool=scanner.name, error=str(exc))
        for name, outcome in outcomes.items():
            result.tools[name] = self._tool_run(name, outcome, truth, kev)
        if SUBJECT in outcomes and len(outcomes) > 1:
            others = PackageSet()
            for name, outcome in outcomes.items():
                if name != SUBJECT:
                    others |= outcome.language
            result.tools[SUBJECT].language_vs_others = others.compare(outcomes[SUBJECT].language)
        sets = {name: o.findings for name, o in outcomes.items()}
        keys = {name: s.keys for name, s in sets.items()}
        result.vuln_ids = {name: sorted(k) for name, k in sorted(keys.items())}
        if len(keys) > 1:
            result.overlap = Overlap.compute(keys)
        if SUBJECT in keys and len(keys) > 1:
            result.kev = KevRecall.compute(SUBJECT, keys, kev)
        if not self.keep_archives:
            archive.unlink(missing_ok=True)
        return result, sets

    @staticmethod
    def _tool_run(
        name: str, outcome: ScanOutcome, truth: PackageSet | None, kev: frozenset[str]
    ) -> ToolRun:
        return ToolRun(
            tool=name,
            packages=truth.compare(outcome.packages) if truth is not None else None,
            os_packages=len(outcome.packages),
            language_packages=len(outcome.language),
            findings=outcome.findings.summary(),
            kev_vulns=sorted(outcome.findings.keys & kev),
            measurement=outcome.measurement,
            cold_measurement=outcome.cold_measurement,
            triage=TriageSummary.from_report(outcome.report, kev) if outcome.report else None,
            notes=outcome.notes,
            error=None
            if outcome.measurement.exit_code == 0
            else f"exit code {outcome.measurement.exit_code}",
        )

    def _kev(self) -> KevCatalog:
        """The one KEV catalog every tool is judged against: Startup-SBOM's cached copy."""
        cache = self.workspace.cache(SUBJECT)
        try:
            with HttpClient(offline=not self.prepare, cache_dir=cache) as http:
                return load_kev(http)
        except NetworkError as exc:
            log.warning("no KEV catalog, KEV recall will be empty: %s", exc)
            return KevCatalog()

    def _source(self, scanner: Scanner) -> str:
        if isinstance(scanner, ContainerScanner):
            return scanner.tool.pinned
        return f"git {self._commit()}"

    @staticmethod
    def _commit() -> str:
        if sha := os.environ.get("GITHUB_SHA"):
            return sha
        try:
            done = subprocess.run(
                ["git", "rev-parse", "HEAD"],  # noqa: S607 - git from PATH, fixed argv
                capture_output=True,
                text=True,
                check=True,
                cwd=Path(__file__).parent,
            )
        except (OSError, subprocess.CalledProcessError):
            return "unknown"
        return done.stdout.strip()

    def _host(self) -> dict[str, str]:
        memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
        return {
            "os": platform.platform(),
            "cpus": str(os.cpu_count() or "?"),
            "memory_gib": f"{memory / 2**30:.1f}",
            "python": sys.version.split()[0],
            "docker": self.docker.version(),
            "ci": "github-actions" if os.environ.get("GITHUB_ACTIONS") else "local",
        }
