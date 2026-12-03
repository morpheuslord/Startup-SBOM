"""SBOM conformance profiles (``--profile ntia|cisa|bsi-tr-03183|cra``).

Judges the SBOM documents a scan writes against minimum-element lists and reports,
per requirement, ``met``, ``not_met`` or ``not_applicable`` (cannot be met from a
filesystem scan), with the field path that was checked::

    from startup_sbom.conformance import evaluate

    result = evaluate(report, ["bsi-tr-03183"], formats=["cyclonedx"])
    result.write(Path("out"))
    if result.strict_failures: ...
"""

from __future__ import annotations

from startup_sbom.conformance.checks import Level, Status
from startup_sbom.conformance.engine import ConformanceReport, evaluate, sbom_formats
from startup_sbom.conformance.profiles import PROFILES, Profile, Requirement

__all__ = [
    "PROFILES",
    "ConformanceReport",
    "Level",
    "Profile",
    "Requirement",
    "Status",
    "evaluate",
    "sbom_formats",
]
