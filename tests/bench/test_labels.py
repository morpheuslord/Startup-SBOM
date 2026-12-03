"""The false-positive labelling sheet: seeded sampling, CSV round trip, tally."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest
from bench.labels import FIELDS, LabelSheet, LabelTally
from bench.metrics import Finding, FindingSet, vuln_keys


def findings(tool: str, *vulns: str) -> FindingSet:
    return FindingSet(tool, (Finding(tool, f"pkg-{v}", "1", v, vuln_keys(v)) for v in vulns))


SETS = {
    "ss": findings("ss", *(f"CVE-2024-{1000 + i}" for i in range(20))),
    "trivy": findings("trivy", "CVE-2024-1000", "CVE-2024-1001"),
    "grype": findings("grype"),
}


def test_sample_is_seeded_and_capped_per_tool() -> None:
    one = LabelSheet.sample("img", SETS, per_tool=5, seed="2026-12-03")
    two = LabelSheet.sample("img", SETS, per_tool=5, seed="2026-12-03")
    other = LabelSheet.sample("img", SETS, per_tool=5, seed="2027-01-01")
    assert one.rows == two.rows
    assert one.rows != other.rows
    tools = [r["tool"] for r in one.rows]
    assert tools.count("ss") == 5
    assert tools.count("trivy") == 2  # fewer than asked: all of them
    assert tools.count("grype") == 0


def test_sample_records_which_tools_reported_the_same_cve() -> None:
    sheet = LabelSheet.sample("img", SETS, per_tool=100, seed="s")
    row = next(r for r in sheet.rows if r["tool"] == "trivy" and r["vuln_id"] == "CVE-2024-1000")
    assert row["reported_by"] == "ss trivy"
    assert row["label"] == ""


@pytest.mark.parametrize("per_tool", [0, -3])
def test_sample_of_nothing(per_tool: int) -> None:
    assert LabelSheet.sample("img", SETS, per_tool=per_tool, seed="s").rows == []
    assert LabelSheet.sample("img", {}, per_tool=5, seed="s").rows == []


def test_sample_dedupes_the_same_vulnerability_on_the_same_package() -> None:
    dup = FindingSet("t", [Finding("t", "p", "1", "CVE-2024-1111", frozenset())] * 4)
    assert len(LabelSheet.sample("img", {"t": dup}, per_tool=10, seed="s").rows) == 1


def test_write_read_round_trip_and_hostile_cells(tmp_path: Path) -> None:
    sheet = LabelSheet([{"image": "a,b", "tool": 'x"y', "reason": "line\nbreak", "junk": "z"}])
    path = tmp_path / "labels.csv"
    sheet.write(path)
    with path.open(encoding="utf-8", newline="") as fh:
        assert next(csv.reader(fh)) == list(FIELDS)
    again = LabelSheet.read(path)
    assert again.rows == sheet.rows
    assert "junk" not in again.rows[0]


def test_tally_counts_labels_case_insensitively() -> None:
    sheet = LabelSheet(
        [
            {"tool": "ss", "label": "TP"},
            {"tool": "ss", "label": " fp "},
            {"tool": "ss", "label": "unsure"},
            {"tool": "ss", "label": "maybe?"},
            {"tool": "ss", "label": ""},
            {"tool": "trivy", "label": "fp"},
            {"tool": "", "label": "tp"},
        ]
    )
    tally = sheet.tally()
    assert list(tally) == ["ss", "trivy"]
    ss = tally["ss"]
    assert (ss.sampled, ss.tp, ss.fp, ss.unsure, ss.unlabelled) == (5, 1, 1, 1, 2)
    assert ss.fp_rate == 0.5
    assert tally["trivy"].fp_rate == 1.0


def test_tally_of_unlabelled_sheet() -> None:
    assert LabelSheet().tally() == {}
    t = LabelTally(sampled=3)
    assert (t.unlabelled, t.fp_rate) == (3, None)
