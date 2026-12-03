"""Manual false-positive labelling: a seeded sample of findings per tool, written as a
CSV for a human to fill in (``label`` = tp | fp | unsure), and the tally once filled."""

from __future__ import annotations

import csv
import random
from collections.abc import Iterable, Mapping
from pathlib import Path

from pydantic import BaseModel, ConfigDict, computed_field

from bench.metrics import FindingSet, ratio

FIELDS = (
    "image", "tool", "vuln_id", "package", "version", "severity",
    "reported_by", "label", "reason", "labeller",
)  # fmt: skip
LABELS = frozenset({"tp", "fp", "unsure"})


class LabelTally(BaseModel):
    """Labels counted for one tool."""

    model_config = ConfigDict(extra="forbid")

    sampled: int = 0
    tp: int = 0
    fp: int = 0
    unsure: int = 0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def unlabelled(self) -> int:
        return self.sampled - self.tp - self.fp - self.unsure

    @computed_field  # type: ignore[prop-decorator]
    @property
    def fp_rate(self) -> float | None:
        """False positives among the decided labels (``unsure`` left out)."""
        return ratio(self.fp, self.tp + self.fp)


class LabelSheet:
    """Rows of the labelling CSV."""

    def __init__(self, rows: Iterable[Mapping[str, str]] = ()) -> None:
        self.rows: list[dict[str, str]] = [{k: str(r.get(k, "")) for k in FIELDS} for r in rows]

    @classmethod
    def sample(
        cls, image: str, sets: Mapping[str, FindingSet], per_tool: int, seed: str
    ) -> LabelSheet:
        """Up to ``per_tool`` distinct (vulnerability, package) findings from each tool,
        drawn with a seed so the same run always yields the same sheet."""
        rng = random.Random(f"{seed}:{image}")  # noqa: S311 - sampling, not security
        rows: list[dict[str, str]] = []
        for tool in sorted(sets):
            distinct = {(f.vuln_id, f.package): f for f in sets[tool].findings}
            picked = sorted(distinct)
            picked = sorted(rng.sample(picked, min(max(per_tool, 0), len(picked))))
            for key in picked:
                finding = distinct[key]
                seen_by = sorted(t for t, s in sets.items() if finding.keys & s.keys)
                rows.append(
                    {
                        "image": image,
                        "tool": tool,
                        "vuln_id": finding.vuln_id,
                        "package": finding.package,
                        "version": finding.version,
                        "severity": finding.severity,
                        "reported_by": " ".join(seen_by),
                    }
                )
        return cls(rows)

    def extend(self, other: LabelSheet) -> None:
        self.rows += other.rows

    def write(self, path: Path) -> None:
        with path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=FIELDS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(self.rows)

    @classmethod
    def read(cls, path: Path) -> LabelSheet:
        with path.open(encoding="utf-8", newline="") as fh:
            return cls(csv.DictReader(fh))

    def tally(self) -> dict[str, LabelTally]:
        """Labels per tool; anything outside tp/fp/unsure counts as unlabelled."""
        out: dict[str, LabelTally] = {}
        for row in self.rows:
            tool = row["tool"].strip()
            if not tool:
                continue
            current = out.get(tool, LabelTally())
            label = row["label"].strip().lower()
            update = {"sampled": current.sampled + 1}
            if label in LABELS:
                update[label] = getattr(current, label) + 1
            out[tool] = current.model_copy(update=update)
        return dict(sorted(out.items()))
