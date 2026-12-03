"""VEX ingest: operator VEX files (``--vex``) and vendor CSAF VEX feeds (``--vendor-vex``).

Entry point: :func:`apply_vex`, called by the matcher after KEV/EPSS enrichment so the
KEV safety rule can see which CVEs are known exploited.
"""

from __future__ import annotations

from startup_sbom.context import ScanContext
from startup_sbom.errors import ParseError
from startup_sbom.models import Package, PackageType, Vulnerability
from startup_sbom.net import HttpClient
from startup_sbom.vulns.normalize import is_cve
from startup_sbom.vulns.vex.apply import VexApplier
from startup_sbom.vulns.vex.documents import VexDocument
from startup_sbom.vulns.vex.feeds import VENDOR_FEEDS, VendorVexFeed, feeds_for
from startup_sbom.vulns.vex.statements import PurlMatcher, VexProduct, VexStatement

__all__ = [
    "VENDOR_FEEDS",
    "PurlMatcher",
    "VendorVexFeed",
    "VexApplier",
    "VexDocument",
    "VexProduct",
    "VexStatement",
    "apply_vex",
]


def apply_vex(
    ctx: ScanContext, vulns: list[Vulnerability], packages: list[Package], http: HttpClient
) -> list[Vulnerability]:
    """Attach matching VEX statements to ``vulns`` and apply the precedence rules."""
    statements: list[VexStatement] = []
    for path in ctx.options.vex_files:
        try:
            doc = VexDocument.load(path)
        except ParseError as exc:
            ctx.warn(f"vex: {exc}")
            ctx.limit(f"operator VEX not applied: {exc}")
            continue
        ctx.vex_sources.append(f"user:{doc.format}:{doc.source}")
        statements.extend(doc.statements)
    if vulns:
        rpm = {p.id for p in packages if p.type == PackageType.RPM}
        cves = {i for v in vulns if v.package in rpm for i in (v.id, *v.aliases) if is_cve(i)}
        for feed in feeds_for(ctx):
            statements.extend(feed.statements(ctx, http, cves))
            ctx.vex_sources.append(f"vendor:{feed.key}")
    if not statements or not vulns:
        return vulns
    applier = VexApplier(ctx, packages, statements)
    out = applier.apply(vulns)
    if applier.changed:
        ctx.limit(
            f"vex: {applier.changed} vulnerability match(es) changed status from VEX statements"
            " (cited in each finding's `vex` list)"
        )
    return out
