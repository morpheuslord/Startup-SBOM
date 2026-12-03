"""Result files of a run (``bench/results/<date>/``) and the models they hold."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from bench.labels import LabelSheet
from bench.measure import Measurement
from bench.metrics import (
    FindingSummary,
    KevRecall,
    Overlap,
    PackageComparison,
    TriageSummary,
)

RESULTS_PATH = Path(__file__).with_name("results")
SCHEMA = 1


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolRun(_Model):
    """One tool on one image."""

    tool: str
    packages: PackageComparison | None = None  # None when there is no ground truth
    os_packages: int = 0
    language_packages: int = 0
    # Startup-SBOM only: its language packages against everything Trivy or Grype found
    language_vs_others: PackageComparison | None = None
    findings: FindingSummary = FindingSummary()
    kev_vulns: list[str] = []
    measurement: Measurement | None = None
    cold_measurement: Measurement | None = None  # Startup-SBOM's online run
    triage: TriageSummary | None = None
    notes: list[str] = []
    error: str | None = None


class ImageResult(_Model):
    """Every tool on one image, compared."""

    name: str
    ref: str
    digest: str
    image_id: str | None = None
    pkgdb: str
    truth_packages: int | None = None
    truth_error: str | None = None
    tools: dict[str, ToolRun] = {}
    overlap: Overlap | None = None
    kev: KevRecall | None = None
    vuln_ids: dict[str, list[str]] = {}  # CVE-level identities per tool, for auditing


class ToolInfo(_Model):
    version: str
    source: str  # pinned image reference, or the git commit for Startup-SBOM


class RunSummary(_Model):
    """When, where and with what a run happened."""

    schema_version: int = SCHEMA
    date: str
    started: datetime
    finished: datetime
    platform: str
    pins_resolved: str
    host: dict[str, str]
    tools: dict[str, ToolInfo]
    intel: dict[str, dict[str, Any]]
    kev_catalog: str | None = None
    kev_entries: int = 0
    images: list[str]
    labels_per_tool: int


class ResultStore:
    """``<root>/<date>/{summary.json, images/<name>.json, fp-labels.csv, notes.md}``."""

    def __init__(self, root: Path = RESULTS_PATH) -> None:
        self.root = root

    def run_dir(self, date: str) -> Path:
        return self.root / date

    def latest(self) -> str:
        dates = sorted(p.name for p in self.root.iterdir() if (p / "summary.json").is_file())
        if not dates:
            raise FileNotFoundError(f"no benchmark results under {self.root}")
        return dates[-1]

    def save_image(self, date: str, result: ImageResult) -> None:
        path = self.run_dir(date) / "images" / f"{result.name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")

    def save_summary(self, summary: RunSummary) -> None:
        path = self.run_dir(summary.date) / "summary.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(summary.model_dump_json(indent=2) + "\n", encoding="utf-8")

    def labels_path(self, date: str) -> Path:
        return self.run_dir(date) / "fp-labels.csv"

    def save_labels(self, date: str, sheet: LabelSheet) -> None:
        """Write the labelling sheet.  Rows already on disk win (they may hold labels);
        only images the sheet does not cover yet are added."""
        path = self.labels_path(date)
        merged = self.labels(date) or LabelSheet()
        covered = {row["image"] for row in merged.rows}
        merged.extend(LabelSheet(r for r in sheet.rows if r["image"] not in covered))
        path.parent.mkdir(parents=True, exist_ok=True)
        merged.write(path)

    def merged_images(self, date: str, images: list[str]) -> list[str]:
        """Image names of an earlier run on the same date, followed by ``images``."""
        path = self.run_dir(date) / "summary.json"
        if not path.is_file():
            return list(images)
        earlier = RunSummary.model_validate_json(path.read_bytes()).images
        return [*earlier, *(n for n in images if n not in earlier)]

    def load(self, date: str) -> tuple[RunSummary, list[ImageResult]]:
        run = self.run_dir(date)
        summary = RunSummary.model_validate_json((run / "summary.json").read_bytes())
        images = {
            p.stem: ImageResult.model_validate_json(p.read_bytes())
            for p in (run / "images").glob("*.json")
        }
        ordered = [images.pop(n) for n in summary.images if n in images]
        return summary, ordered + [images[k] for k in sorted(images)]

    def labels(self, date: str) -> LabelSheet | None:
        path = self.labels_path(date)
        return LabelSheet.read(path) if path.is_file() else None

    def notes(self, date: str) -> str | None:
        path = self.run_dir(date) / "notes.md"
        return path.read_text(encoding="utf-8") if path.is_file() else None
