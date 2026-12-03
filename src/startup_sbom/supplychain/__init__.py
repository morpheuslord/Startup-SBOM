"""Supply-chain / vendor-chain analysis (pipeline step 9).

:func:`analyze` answers two questions for a scanned root filesystem:

* **Where does the code come from?**  Repository provenance per package
  (third-party repositories, unsigned/locally built packages, packages absent from
  every configured repository, superseded versions, modified files, unmanaged
  binaries, known-compromised releases, an end-of-life distribution).
* **How far does an issue in one vendor/package reach?**  A vendor → source →
  binary package → file → service graph and, for every vulnerable or high-risk
  package, the services it reaches through code-loading edges (the xz → liblzma →
  libsystemd → sshd class of chain), with one example path per service.

The analysis runs in two halves.  :func:`survey` reads the target (repositories,
signatures, file ownership) before vulnerability matching and returns a
:class:`~startup_sbom.models.SupplyChainInventory` the report keeps;
:func:`assess` runs after matching from that inventory alone, which is what lets
``startup-sbom rematch`` redo it without the target.

The distribution EOL lookup is network-backed and therefore separate:
:func:`~startup_sbom.supplychain.eol.lookup_eol` should populate
``report.os.eol`` before :func:`assess` runs.
"""

from __future__ import annotations

from collections.abc import Iterable

from startup_sbom.context import ScanContext
from startup_sbom.models import Report, Severity, SupplyChain, SupplyChainInventory
from startup_sbom.pkgdb.base import PackageRecord
from startup_sbom.pkgdb.ownership import FileOwnerIndex
from startup_sbom.supplychain.blast import blast_radius
from startup_sbom.supplychain.eol import lookup_eol
from startup_sbom.supplychain.graph import (
    RunningSet,
    VendorGraph,
    build_graph,
    compute_running,
)
from startup_sbom.supplychain.integrity import IntegrityResult, verify_integrity
from startup_sbom.supplychain.provenance import report_findings, target_findings
from startup_sbom.supplychain.repos import analyze_repositories
from startup_sbom.supplychain.vendors import summarize_vendors, vendor_map

__all__ = [
    "VendorGraph",
    "analyze",
    "assess",
    "blast_radius",
    "build_graph",
    "lookup_eol",
    "survey",
]


def analyze(
    report: Report,
    records: list[PackageRecord],
    ctx: ScanContext,
    owners: FileOwnerIndex,
    *,
    unmanaged_executables: Iterable[str] = (),
) -> SupplyChain:
    """Run the whole supply-chain analysis (:func:`survey`, then :func:`assess`).

    ``report.supply_chain`` itself is *not* assigned; the caller does that.
    """
    inventory, running = survey(
        report, records, ctx, owners, unmanaged_executables=unmanaged_executables
    )
    return assess(report, inventory, ctx, running)


def survey(
    report: Report,
    records: list[PackageRecord],
    ctx: ScanContext,
    owners: FileOwnerIndex,
    *,
    unmanaged_executables: Iterable[str] = (),
) -> tuple[SupplyChainInventory, RunningSet]:
    """Read everything the supply-chain analysis needs from the target.

    Returns the :class:`SupplyChainInventory` that the report keeps for rematches,
    and the running set built while reading it (pass both to :func:`assess`).
    Mutates ``report.packages`` in place: ``repository`` is filled when the
    package reader left it empty and ``provenance_flags`` gains the provenance
    flags found (``third_party_repo``, ``unsigned``, ``local_build``,
    ``not_in_repository``, ``repo_version_mismatch``, ``repo_checksum_mismatch``,
    ``unknown_signing_key``, ``modified_file``).  Limitations and warnings are
    recorded on ``ctx``.
    """
    inventory = SupplyChainInventory()
    running = compute_running(report, owners, ctx.fs, inventory=inventory)
    repos = analyze_repositories(ctx, report.packages, records)
    repos.apply(report.packages)

    integrity: IntegrityResult | None = None
    if ctx.options.integrity_check:
        integrity = verify_integrity(
            ctx, records, running, owners, extra_paths=(b.path for b in report.binaries)
        )

    ownership_known = any(r.files for r in records) or not records
    inventory.findings = target_findings(
        report,
        repos,
        running,
        integrity=integrity,
        unmanaged_executables=unmanaged_executables,
        fs=ctx.fs,
        ownership_known=ownership_known,
    )
    if not ownership_known:
        ctx.limit(
            "package databases record no file lists; unowned running files were not "
            "classified as unmanaged"
        )
    inventory.vendors = vendor_map(report.packages, repos.trust)
    return inventory, running


def assess(
    report: Report,
    inventory: SupplyChainInventory,
    ctx: ScanContext,
    running: RunningSet | None = None,
) -> SupplyChain:
    """The supply-chain section, from the inventory and the matching results.

    Never reads the target: without ``running`` (a rematch) the running set is
    rebuilt from what ``inventory`` recorded.  Adds ``suspicious_version`` to
    known-compromised packages' ``provenance_flags``.
    """
    if running is None:
        running = compute_running(report, inventory=inventory)
    findings = report_findings(report, running, inventory.findings)
    vendors = inventory.vendors
    flagged = {f.subject for f in findings if f.severity.rank >= Severity.MEDIUM.rank} & set(
        vendors
    )
    graph = build_graph(report, running, flagged=flagged, vendor_of=vendors)
    if graph.truncated:
        ctx.limit("supply-chain graph truncated at its node/edge budget")
    radius = blast_radius(report, graph, findings=findings)
    return SupplyChain(
        vendors=summarize_vendors(report, running, vendors),
        findings=findings,
        blast_radius=radius,
        nodes=graph.sorted_nodes(),
        edges=graph.sorted_edges(),
    )
