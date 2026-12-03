"""Cross-check Startup-SBOM's conformance.json against sbomqs compliance reports.

Usage::

    sbomqs_crosscheck.py conformance.json PROFILE:FORMAT:SBOMQS_REPORT.json [...]

``PROFILE`` is a Startup-SBOM profile (ntia, cisa, bsi-tr-03183) and ``FORMAT`` the SBOM
format both tools judged (cyclonedx, spdx3).  For every requirement both tools check,
our status is compared with sbomqs (met there means every element scored 10/10).
Requirements we report as not applicable to an analysed SBOM are skipped: sbomqs
scores them as plain failures.  Disagreements become workflow warnings, a table goes
to the job summary, and the exit code is 1 when the tools disagree (2 on bad input).
"""

from __future__ import annotations

import json
import os
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

#: Our requirement id -> sbomqs ``section_data_field`` for the matching sbomqs profile.
MAPPING: dict[str, dict[str, str]] = {
    "ntia": {
        "NTIA-DF-1": "Package Supplier",
        "NTIA-DF-2": "Package Name",
        "NTIA-DF-3": "Package Version",
        "NTIA-DF-4": "Other Uniq IDs",
        "NTIA-DF-5": "Dependencies",
        "NTIA-DF-6": "Author",
        "NTIA-DF-7": "Timestamp",
        "NTIA-AS-1": "Machine-Readable Formats",
    },
    "cisa": {
        "CISA-M1": "Author",
        "CISA-M3": "Data Format",
        "CISA-M4": "Spec Version",
        "CISA-M5": "Generation Context",
        "CISA-M6": "Timestamp",
        "CISA-M7": "Tool Name",
        "CISA-M8": "Tool Version",
        "CISA-C1": "Producer",
        "CISA-C2": "Relationships",
        "CISA-C3": "Hash Value",
        "CISA-C5": "Unique ID",
        "CISA-C7": "Name",
        "CISA-C8": "Version",
    },
    "bsi-tr-03183": {
        "BSI-F1": "specification version",
        "BSI-S1": "creator of SBOM",
        "BSI-S2": "timestamp",
        "BSI-SA1": "SBOM-URI",
        "BSI-C1": "component creator",
        "BSI-C2": "component name",
        "BSI-C3": "component version",
        "BSI-C8": "executable property",
        "BSI-C9": "archive property",
        "BSI-C10": "structured property",
        "BSI-CA3": "other unique identifiers",
    },
}


_CONTAINS = (
    "sbomqs only counts DEPENDS_ON edges from the primary component; NTIA defines the "
    "relationship as inclusion, which the SPDX 3 output states with `contains`"
)
#: Disagreements that are a documented difference of interpretation, not a bug.
KNOWN_DIFFERENCES: dict[tuple[str, str, str], str] = {
    ("ntia", "spdx3", "NTIA-DF-5"): _CONTAINS,
    ("cisa", "spdx3", "CISA-C2"): _CONTAINS,
}


def _escape(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def sbomqs_status(report: dict[str, Any]) -> dict[str, bool]:
    """``section_data_field`` -> whether every element of it scored 10 in sbomqs."""
    passed: dict[str, bool] = defaultdict(lambda: True)
    for section in report.get("sections") or []:
        if not isinstance(section, dict):
            continue
        name = str(section.get("section_data_field", ""))
        passed[name] = passed[name] and section.get("score") == 10
    return dict(passed)


def compare(
    conformance: dict[str, Any], profile: str, sbom_format: str, sbomqs: dict[str, Any]
) -> list[tuple[str, str, str, str]]:
    """Rows ``(id, ours, sbomqs, verdict)`` for every requirement both tools judge."""
    ours = next(
        (
            p
            for p in conformance.get("profiles", [])
            if p.get("profile") == profile and p.get("sbom", {}).get("format") == sbom_format
        ),
        None,
    )
    if ours is None:
        raise ValueError(f"conformance.json has no {profile} result for {sbom_format}")
    theirs = sbomqs_status(sbomqs)
    rows = []
    for req in ours.get("requirements", []):
        field = MAPPING.get(profile, {}).get(req.get("id", ""))
        if field is None or field not in theirs:
            continue
        status = req.get("status")
        other = "met" if theirs[field] else "not_met"
        if status == "not_applicable":
            verdict = "skipped (not applicable to an analysed SBOM)"
        elif status == other:
            verdict = "agree"
        elif (profile, sbom_format, req["id"]) in KNOWN_DIFFERENCES:
            verdict = f"known difference: {KNOWN_DIFFERENCES[profile, sbom_format, req['id']]}"
        else:
            verdict = "DISAGREE"
        rows.append((req["id"], str(status), other, verdict))
    return rows


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        sys.stderr.write(__doc__ or "")
        return 2
    try:
        conformance = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
        lines = ["## Conformance cross-check with sbomqs", ""]
        disagreements = 0
        for spec in argv[1:]:
            profile, sbom_format, path = spec.split(":", 2)
            sbomqs = json.loads(Path(path).read_text(encoding="utf-8"))
            rows = compare(conformance, profile, sbom_format, sbomqs)
            lines += [f"### {profile} / {sbom_format}", "", "| Requirement | Startup-SBOM "
                      "| sbomqs | Verdict |", "|---|---|---|---|"]  # fmt: skip
            for rid, ours, theirs, verdict in rows:
                lines.append(f"| {rid} | {ours} | {theirs} | {verdict} |")
                if verdict == "DISAGREE":
                    disagreements += 1
                    sys.stdout.write(
                        f"::warning title=sbomqs cross-check::{_escape(profile)}/"
                        f"{_escape(sbom_format)} {_escape(rid)}: startup-sbom says "
                        f"{_escape(ours)}, sbomqs says {_escape(theirs)}\n"
                    )
            lines.append("")
    except (OSError, ValueError, KeyError) as exc:
        sys.stderr.write(f"cross-check failed: {exc}\n")
        return 2
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    text = "\n".join(lines) + "\n"
    if summary:
        with Path(summary).open("a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 1 if disagreements else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
