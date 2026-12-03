"""Enrich mode: add Startup-SBOM's analysis to an SBOM another tool produced.

``startup-sbom enrich --sbom IN.json TARGET`` scans ``TARGET`` as usual, joins the
scanned packages to the components of ``IN.json`` (CycloneDX 1.4-1.7, SPDX 2.3 or
SPDX 3.0.1 JSON) and writes a CycloneDX SBOM that keeps every input component and
adds reachability, triggers, exposure, SSVC, attack chains, services, dependency
edges and vulnerabilities::

    from startup_sbom.enrich import Enrichment
    from startup_sbom.report import RenderOptions, render

    enrichment = Enrichment.load(Path("syft.cdx.json"))
    summary = enrichment.attach(report)
    text = render(report, "cyclonedx", RenderOptions(overlay=enrichment))
"""

from __future__ import annotations

from startup_sbom.enrich.inputs import InputSbom, parse_sbom, read_sbom
from startup_sbom.enrich.join import JoinSummary, PackageKey, SbomJoin
from startup_sbom.enrich.overlay import ComponentInsights, Enrichment

__all__ = [
    "ComponentInsights",
    "Enrichment",
    "InputSbom",
    "JoinSummary",
    "PackageKey",
    "SbomJoin",
    "parse_sbom",
    "read_sbom",
]
