"""Scan orchestration: target → inventory → services → linkage → vulns → threats → chains.

A scan runs in two halves.  The *inventory* half reads the target (OS, packages,
services, binaries, language packages, supply-chain provenance) and records what
the rest needs in ``report.inventory``.  The *assessment* half (vulnerability
matching, EOL, supply-chain reach, threats, intel, chains, explanations) reads only
the report.  :func:`rematch` runs the assessment half again on a stored report,
and :func:`scan` does so itself when the result cache already holds the target.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from startup_sbom import __version__
from startup_sbom.context import ScanContext, ScanOptions
from startup_sbom.errors import ScanCancelledError, TargetError
from startup_sbom.log import capture_ops
from startup_sbom.models import (
    Activation,
    Binary,
    Coverage,
    Inventory,
    Package,
    Report,
    ScanMetadata,
    Service,
    Severity,
    SSVCDecision,
    Summary,
    SupplyChain,
    SupplyChainInventory,
    VulnStatus,
)
from startup_sbom.net import HttpClient
from startup_sbom.pkgdb.base import PackageRecord
from startup_sbom.pkgdb.ownership import FileOwnerIndex

if TYPE_CHECKING:
    from startup_sbom.resultcache import ResultCache
    from startup_sbom.sources import AcquiredTarget
    from startup_sbom.supplychain.graph import RunningSet

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ProgressEvent:
    """Emitted when a pipeline stage starts (``index`` is 1-based)."""

    stage: str
    index: int
    total: int


ProgressFn = Callable[[ProgressEvent], None]


@dataclass(frozen=True, slots=True)
class ActivityEvent:
    """What the scan is doing right now, for live displays and the live analyst.

    ``kind`` is ``op`` (one raw operation, from the :data:`~startup_sbom.log.ops`
    log), ``digest`` (what a finished stage found, with ``data`` holding its key
    numbers), ``warning`` (a non-fatal problem) or ``stage-failed``.
    """

    stage: str
    kind: str
    message: str
    data: Mapping[str, object] = field(default_factory=dict)


ActivityFn = Callable[[ActivityEvent], None]


def _stage_count(options: ScanOptions, *, inventory: bool = True, live_host: bool = False) -> int:
    """Stages a scan runs; with ``inventory=False`` only those a rematch runs."""
    assessment = 4 + sum((bool(options.vuln_sources), options.eol, options.prefetch_intel))
    if not inventory:
        return assessment
    optional = (options.language_packages, options.mode != "static", live_host)
    return assessment + 5 + sum(optional)


class _Stages:
    """Runs pipeline stages, isolating failures so one broken stage never sinks a scan."""

    def __init__(
        self,
        ctx: ScanContext,
        progress: ProgressFn | None,
        *,
        strict: bool,
        cancel: threading.Event | None = None,
        activity: ActivityFn | None = None,
        total: int | None = None,
    ) -> None:
        self.ctx = ctx
        self.progress = progress
        self.activity = activity
        self.current = ""
        self.strict = strict
        self.cancel = cancel
        self.index = 0
        self.total = _stage_count(ctx.options) if total is None else total
        self.failed: list[str] = []

    @contextmanager
    def stage(self, title: str) -> Iterator[None]:
        if self.cancel is not None and self.cancel.is_set():
            raise ScanCancelledError(f"scan cancelled before: {title}")
        self.index += 1
        self.current = title
        if self.progress is not None:
            self.progress(ProgressEvent(title, self.index, self.total))
        log.info("stage %d/%d: %s", self.index, self.total, title)
        try:
            yield
        except ScanCancelledError:
            raise
        except Exception as exc:
            if self.strict:
                raise
            log.debug("stage %r failed", title, exc_info=True)
            self.failed.append(title)
            self.ctx.warn(f"{title} failed: {type(exc).__name__}: {exc}")
            self.emit("stage-failed", f"{type(exc).__name__}: {exc}")
            self.ctx.limit(f"{title} did not complete; results are partial")

    @contextmanager
    def observed(self) -> Iterator[None]:
        """Route warnings and raw operations to the activity sink while stages run."""
        if self.activity is None:
            yield
            return
        self.ctx.on_warning = lambda message: self.emit("warning", message)
        with capture_ops(lambda rec: self.emit("op", rec.getMessage())):
            yield

    def emit(self, kind: str, message: str, **data: object) -> None:
        """Send an activity event for the current stage (never raises)."""
        if self.activity is None:
            return
        try:
            self.activity(ActivityEvent(self.current, kind, message, data))
        except ScanCancelledError:
            raise
        except Exception:
            log.debug("activity sink failed", exc_info=True)

    def digest(self, build: Callable[..., tuple[str, dict[str, object]]], *args: object) -> None:
        """Summarise what the stage that just ran found (only when someone listens).

        The digest is built lazily and a failure to build it is logged, never raised:
        a summary must not turn a successful stage into a failed one.
        """
        if self.activity is None:
            return
        try:
            message, data = build(*args)
        except Exception:
            log.debug("digest for %r failed", self.current, exc_info=True)
            return
        self.emit("digest", message, **data)


@contextmanager
def _client(http: HttpClient | None, options: ScanOptions) -> Iterator[HttpClient]:
    """The caller's HTTP client, or one owned (and closed) here."""
    if http is not None:
        yield http
        return
    client = HttpClient(
        offline=options.offline,
        cache_dir=options.cache_dir,
        timeout=options.http_timeout,
        trust=options.tls,
    )
    try:
        yield client
    finally:
        client.close()


def scan(
    target: str,
    options: ScanOptions | None = None,
    *,
    http: HttpClient | None = None,
    progress: ProgressFn | None = None,
    strict: bool = False,
    cancel: threading.Event | None = None,
    activity: ActivityFn | None = None,
) -> Report:
    """Analyse ``target`` and return a complete :class:`~startup_sbom.models.Report`.

    ``target`` uses the scheme syntax of the CLI (``dir:/mnt/root``, ``tar:x.tar``,
    ``docker:web``, ``oci-dir:./img`` …).  The scan never executes, mounts or
    modifies anything in the target.  With ``strict=True`` stage failures raise
    instead of being recorded as warnings.  Setting ``cancel`` stops the scan at
    the next stage boundary with :class:`~startup_sbom.errors.ScanCancelledError`.
    ``activity`` receives raw operations, stage digests and warnings as they happen.

    With ``options.result_cache``, an archive or image already scanned by this tool
    version with the same inventory options is not analysed again: its stored
    inventory is re-matched instead (see :mod:`startup_sbom.resultcache`).
    """
    from startup_sbom.sources import open_target, parse_target

    options = options or ScanOptions()
    started = datetime.now(UTC)
    spec = parse_target(target)
    cache = _result_cache(options)
    key = cache.key(spec.scheme, spec.content_digest(), options) if cache else None
    stored = cache.load(key) if cache and key else None
    if stored is not None:
        stored.metadata.target.reference = spec.label
    with _client(http, options) as client:
        if stored is None:
            with open_target(
                spec, platform=options.platform, offline=options.offline, tls=options.tls
            ) as acquired:
                if cache is not None and key is None:
                    key = cache.key(acquired.target.kind, acquired.image_digest, options)
                    stored = cache.load(key) if key else None
                if stored is None:
                    report, complete = _scan_acquired(
                        acquired, options, client, started, progress, strict, cancel, activity
                    )
                    if cache is not None and key is not None and complete:
                        cache.store(key, report)
                    return report
                stored.metadata.target = acquired.target
        log.info("result cache hit: re-matching the inventory of %s", _inventory_id(stored))
        return rematch(
            stored,
            options,
            http=client,
            progress=progress,
            strict=strict,
            cancel=cancel,
            activity=activity,
        )


def rematch(
    report: Report,
    options: ScanOptions | None = None,
    *,
    http: HttpClient | None = None,
    progress: ProgressFn | None = None,
    strict: bool = False,
    cancel: threading.Event | None = None,
    activity: ActivityFn | None = None,
) -> Report:
    """Re-run vulnerability matching and every later stage on the inventory in ``report``.

    Nothing is read from the target, which need not exist any more, and ``report``
    is not modified.  With the same vulnerability data and options the result equals
    a fresh scan of the target, apart from its scan id and timestamps.  Raises
    :class:`~startup_sbom.errors.TargetError` when ``report`` has no inventory
    (reports written before schema 2.3).
    """
    from startup_sbom.rootfs import DetachedRootFS

    stored = report.inventory
    if stored is None:
        raise TargetError(
            "the report has no inventory section (it predates report schema 2.3); "
            "scan the target again to get one"
        )
    options = options or ScanOptions()
    fresh = _from_inventory(report, stored)
    ctx = ScanContext(
        fs=DetachedRootFS(),
        options=options,
        os=fresh.os,
        container=fresh.container,
        warnings=list(stored.warnings),
        limitations=list(stored.limitations),
    )
    if stored.tool_version != __version__:
        ctx.warn(
            f"inventory taken by startup-sbom {stored.tool_version}; scan the target again "
            f"to apply the inventory changes of {__version__}"
        )
    stages = _Stages(
        ctx,
        progress,
        strict=strict,
        cancel=cancel,
        activity=activity,
        total=_stage_count(options, inventory=False),
    )
    with _client(http, options) as client, stages.observed():
        _assess(fresh, ctx, client, stages, None)
    fresh.metadata.finished = datetime.now(UTC)
    return fresh


def _result_cache(options: ScanOptions) -> ResultCache | None:
    if not options.result_cache:
        return None
    from startup_sbom.resultcache import ResultCache

    return ResultCache.under(options.cache_dir)


def _inventory_id(report: Report) -> str:
    return report.inventory.scan_id if report.inventory is not None else "?"


def _from_inventory(report: Report, stored: Inventory) -> Report:
    """A new report holding deep copies of the inventory of ``report`` and nothing else."""
    cov = report.metadata.coverage
    return Report(
        metadata=ScanMetadata(
            tool_version=__version__,
            scan_id=str(uuid.uuid4()),
            started=datetime.now(UTC),
            target=report.metadata.target.model_copy(deep=True),
            coverage=Coverage(
                package_databases=list(cov.package_databases),
                init_systems=list(cov.init_systems),
                analysis_mode=cov.analysis_mode,
                runtime_probes=list(cov.runtime_probes),
                live_processes=cov.live_processes,
            ),
        ),
        os=report.os.model_copy(deep=True, update={"eol": None}),
        container=report.container.model_copy(deep=True) if report.container else None,
        identity=report.identity.model_copy(deep=True) if report.identity else None,
        evidence=[e.model_copy(deep=True) for e in stored.evidence],
        packages=[p.model_copy(deep=True) for p in report.packages],
        services=[s.model_copy(deep=True) for s in report.services],
        binaries=[b.model_copy(deep=True) for b in report.binaries],
        inventory=stored.model_copy(deep=True),
    )


def _scan_acquired(
    acquired: AcquiredTarget,
    options: ScanOptions,
    http: HttpClient,
    started: datetime,
    progress: ProgressFn | None,
    strict: bool,
    cancel: threading.Event | None,
    activity: ActivityFn | None,
) -> tuple[Report, bool]:
    """Full scan of an opened target; the flag says whether every inventory stage ran."""
    ctx = ScanContext(fs=acquired.fs, options=options, container=acquired.container)
    report = Report(
        metadata=ScanMetadata(
            tool_version=__version__,
            scan_id=str(uuid.uuid4()),
            started=started,
            target=acquired.target,
        ),
        container=acquired.container,
    )
    stages = _Stages(
        ctx,
        progress,
        strict=strict,
        cancel=cancel,
        activity=activity,
        total=_stage_count(options, live_host=acquired.live_host),
    )
    with stages.observed():
        supply, running = _inventory(report, ctx, stages, acquired.live_host)
        complete = not stages.failed
        report.inventory = Inventory(
            scan_id=report.metadata.scan_id,
            started=started,
            tool_version=__version__,
            warnings=sorted(set(ctx.warnings + acquired.fs.warnings + list(acquired.warnings))),
            limitations=sorted(set(ctx.limitations)),
            evidence=list(report.evidence),
            supply_chain=supply,
        )
        # From here on a scan and a rematch run the same code on the same state.
        ctx.warnings = list(report.inventory.warnings)
        _assess(report, ctx, http, stages, running)
    report.metadata.finished = datetime.now(UTC)
    return report, complete


def _inventory(
    report: Report, ctx: ScanContext, stages: _Stages, live_host: bool
) -> tuple[SupplyChainInventory, RunningSet | None]:
    """The stages that read the target; fills ``os``, packages, services and binaries."""
    from startup_sbom import binaries, distro, initsys, langpkgs, pkgdb
    from startup_sbom import digest as dg
    from startup_sbom import supplychain as sc
    from startup_sbom.identity import IdentityReader

    opts = ctx.options
    coverage: Coverage = report.metadata.coverage
    records: list[PackageRecord] = []
    dbs: list[str] = []
    owners = FileOwnerIndex(ctx.fs)
    services: list[Service] = []
    bins: dict[str, Binary] = {}
    unmanaged: list[str] = []

    with stages.stage("Identifying operating system"):
        ctx.os = distro.identify(ctx.fs)
        report.os = ctx.os
        report.identity = IdentityReader(ctx.fs, report.metadata.target, report.container).read()
        stages.digest(dg.os_digest, ctx.os)

    with stages.stage("Reading package databases"):
        records, dbs = pkgdb.read_all(ctx)
        coverage.package_databases = sorted(dbs)
        if not dbs:
            ctx.limit("no supported package database found; ownership cannot be attributed")
        owners.add_records(records)
        stages.digest(dg.packages_digest, [r.package for r in records], dbs)

    with stages.stage("Discovering services"):
        services = initsys.discover_all(ctx)
        coverage.init_systems = sorted({s.init_system.value for s in services})
        _attach_boot_timing(ctx, services, live_host)
        for svc in services:
            pkgs: list[str] = []
            for exe in svc.executables:
                for owner in owners.owners(exe):
                    if owner not in pkgs:
                        pkgs.append(owner)
            svc.packages = pkgs
        stages.digest(dg.services_digest, services)

    exec_users: dict[str, list[str]] = defaultdict(list)
    for svc in services:
        for exe in svc.executables:
            exec_users[exe].append(svc.id)

    with stages.stage("Analysing executables and linked libraries"):
        bins = binaries.analyze_executables(
            ctx, sorted(exec_users), owners, max_depth=opts.max_link_depth, used_by=exec_users
        )
        privileged = binaries.find_privileged(ctx, records, owners)
        if opts.link_analysis:
            # Library closures of setuid/capability binaries: what a local user can make
            # run as root.  R5 (library flaw via a setuid binary) needs these edges.
            elf_paths = [p.path for p in privileged if p.kind == "elf" and p.path not in bins]
            closures = binaries.analyze_executables(
                ctx, elf_paths, owners, max_depth=opts.max_link_depth
            )
            privileged = [closures.get(p.path, p) for p in privileged]
        for priv in privileged:
            existing = bins.get(priv.path)
            if existing is None:
                bins[priv.path] = priv
            else:
                existing.setuid = existing.setuid or priv.setuid
                existing.setgid = existing.setgid or priv.setgid
                existing.capabilities = sorted(set(existing.capabilities) | set(priv.capabilities))
        unmanaged = binaries.find_unmanaged_executables(ctx, owners)
        stages.digest(dg.binaries_digest, list(bins.values()), unmanaged)

    if opts.mode != "static":
        with stages.stage("Confirming with the target's own tools (sandboxed)"):
            _chroot_probes(ctx, coverage, stages, services, bins, records, dbs, owners)

    if opts.language_packages:
        with stages.stage("Inventorying embedded language packages"):
            lang = langpkgs.scan(ctx, owners, executables=sorted(exec_users))
            records.extend(lang)
            for rec in lang:
                owners.add(rec.package.id, rec.files)
            stages.digest(dg.language_digest, [r.package for r in lang])

    report.packages = _dedupe_packages(records, ctx)
    report.services = services
    report.binaries = list(bins.values())

    supply, running = SupplyChainInventory(), None
    with stages.stage("Analysing supply chain"):
        supply, running = sc.survey(report, records, ctx, owners, unmanaged_executables=unmanaged)
        stages.digest(dg.supply_chain_digest, SupplyChain(findings=supply.findings))

    if live_host:
        with stages.stage("Observing code loaded on the live host"):
            _runtime_evidence(report, ctx, owners, supply, stages)
    return supply, running


def _assess(
    report: Report,
    ctx: ScanContext,
    http: HttpClient,
    stages: _Stages,
    running: RunningSet | None,
) -> None:
    """The stages that only read the report: shared by scans and rematches."""
    from startup_sbom import digest as dg
    from startup_sbom import distro, threat, vulns
    from startup_sbom import supplychain as sc
    from startup_sbom.runtime import RuntimeEvidence

    opts = ctx.options
    coverage: Coverage = report.metadata.coverage
    coverage.offline = opts.offline
    coverage.vulnerability_ecosystems = list(ctx.os.vuln_ecosystems)
    if not opts.derivative_fallback:
        fallback = distro.derivative_fallback_ecosystem(ctx.os)
        coverage.vulnerability_ecosystems = [
            e for e in coverage.vulnerability_ecosystems if e != fallback
        ]
    supply = report.inventory.supply_chain if report.inventory else SupplyChainInventory()

    if opts.vuln_sources:
        with stages.stage("Matching vulnerabilities"):
            report.vulnerabilities = vulns.match_vulnerabilities(ctx, report.packages, http)
            coverage.vulnerability_sources = sorted(
                {s for v in report.vulnerabilities for s in v.sources} | ctx.vuln_sources_used
            )
            coverage.vex_sources = sorted(set(ctx.vex_sources))
            stages.digest(
                dg.vulns_digest, [v for v in report.vulnerabilities if v.status in _ACTIVE]
            )
    else:
        ctx.limit("vulnerability matching disabled")

    if opts.eol:
        with stages.stage("Checking end-of-life status"):
            report.os.eol = sc.eol.lookup_eol(ctx.os, http)
            stages.digest(dg.eol_digest, report.os.eol)

    with stages.stage("Tracing supply-chain blast radius"):
        report.supply_chain = sc.assess(report, supply, ctx, running)
        RuntimeEvidence.rate(report, supply)
        stages.digest(dg.supply_chain_digest, report.supply_chain)

    with stages.stage("Reversing vulnerabilities into threats"):
        report.threats = threat.reverse_vulnerabilities(report, ctx)
        stages.digest(dg.threats_digest, report.threats)

    if opts.prefetch_intel and report.threats:
        with stages.stage("Prefetching vulnerability intelligence"):
            from startup_sbom import intel

            report.intel = intel.prefetch(report, ctx, http)
            if report.intel:
                # Re-reverse with intel in hand: public PoC / active exploitation
                # can only raise SSVC exploitation and risk, never lower them.
                report.threats = threat.reverse_vulnerabilities(report, ctx)

    with stages.stage("Mapping chained attacks"):
        report.attack_chains = threat.build_attack_chains(report, report.threats, ctx)
        stages.digest(dg.chains_digest, report)

    with stages.stage("Explaining results"):
        _explain(report)

    _finalize(report, ctx)


def _chroot_probes(
    ctx: ScanContext,
    coverage: Coverage,
    stages: _Stages,
    services: list[Service],
    bins: dict[str, Binary],
    records: list[PackageRecord],
    dbs: list[str],
    owners: FileOwnerIndex,
) -> None:
    """Chroot mode: run the sandboxed probes, or explain why the scan stays static."""
    from startup_sbom import sandbox

    try:
        box = sandbox.open_sandbox(ctx, ctx.fs)
    except sandbox.SandboxUnavailable as exc:
        message = f"chroot mode unavailable, results are from static analysis only: {exc}"
        if ctx.options.mode == "chroot":
            ctx.warn(message)
        ctx.limit(message)
        stages.emit("digest", f"stayed static: {exc}")
        return
    coverage.analysis_mode = "chroot"
    outcomes = sandbox.run_all(
        ctx,
        box,
        services=services,
        binaries=bins.values(),
        records=records,
        databases=dbs,
        owners=owners,
    )
    coverage.runtime_probes = sorted(o.name for o in outcomes if o.ran)
    for o in outcomes:
        if not o.ran:
            ctx.limit(f"chroot probe {o.name} did not run: {o.summary}")
    stages.emit(
        "digest",
        f"{box.runs:,} sandboxed command(s); "
        + "; ".join(f"{o.name}: {o.summary}" for o in outcomes),
        probes=coverage.runtime_probes,
        sandboxed_runs=box.runs,
    )


def _runtime_evidence(
    report: Report,
    ctx: ScanContext,
    owners: FileOwnerIndex,
    supply: SupplyChainInventory,
    stages: _Stages,
) -> None:
    """host: mode: which packages' code is in memory, and what still runs replaced code."""
    from startup_sbom.log import ops
    from startup_sbom.runtime import RuntimeEvidence
    from startup_sbom.sources.host import MAX_PROCESSES, ProcReader

    snap = ProcReader().snapshot()
    ops.info(
        "proc: %s process(es) read, %s unreadable, %s in other mount namespaces",
        f"{len(snap.processes):,}",
        f"{snap.unreadable:,}",
        f"{snap.other_namespace:,}",
    )
    summary = RuntimeEvidence(report, ctx.fs, owners).apply(snap, inventory=supply)
    report.metadata.coverage.live_processes = summary.processes
    if snap.unreadable:
        ctx.limit(
            f"runtime evidence: the memory maps of {snap.unreadable:,} process(es) could not be "
            "read (run as root to see every process); stale-library findings may be missing"
        )
    if snap.other_namespace:
        ctx.limit(
            f"runtime evidence: {snap.other_namespace:,} process(es) run in other mount "
            "namespaces (containers) and were not compared; scan their images to cover them"
        )
    if snap.truncated:
        ctx.limit(
            f"runtime evidence: only the first {MAX_PROCESSES:,} processes were read; "
            "stale-library findings may be missing"
        )
    stages.emit(
        "digest",
        f"{summary.processes:,} live process(es) read; code of {summary.loaded_packages:,} "
        f"package(s) in memory; {summary.stale:,} service(s) still run replaced code",
        processes=summary.processes,
        loaded_packages=summary.loaded_packages,
        stale=summary.stale,
    )


def _explain(report: Report) -> None:
    try:
        from startup_sbom.explain import explain_report
    except ImportError:  # pragma: no cover - module still landing
        return
    explain_report(report)


def _attach_boot_timing(ctx: ScanContext, services: list[Service], live_host: bool) -> None:
    from startup_sbom.boottime import load_boot_timing
    from startup_sbom.sources.host import live_boot_timing

    timings: dict[str, float] = {}
    if ctx.options.boot_timing_file is not None:
        timings = load_boot_timing(ctx.options.boot_timing_file)
    elif live_host:
        timings = live_boot_timing()
    if not timings:
        return
    for svc in services:
        value = timings.get(svc.name)
        if value is None and "." not in svc.name:
            value = timings.get(svc.name + ".service")
        if value is not None:
            svc.start_time_ms = value


def _dedupe_packages(records: list[PackageRecord], ctx: ScanContext) -> list[Package]:
    seen: dict[str, Package] = {}
    for rec in records:
        pkg = rec.package
        if pkg.id in seen:
            if seen[pkg.id] != pkg:
                ctx.warn(f"duplicate package id {pkg.id}; keeping the first occurrence")
            continue
        seen[pkg.id] = pkg
    return list(seen.values())


_ACTIVE = (VulnStatus.AFFECTED, VulnStatus.NO_FIX_AVAILABLE, VulnStatus.UNDER_INVESTIGATION)


def _finalize(report: Report, ctx: ScanContext) -> None:
    """Collect warnings and limitations, sort everything canonically, compute the summary."""
    report.warnings = sorted(set(ctx.warnings + report.warnings))
    report.metadata.coverage.limitations = sorted(set(ctx.limitations))
    report.packages.sort(key=lambda p: (p.type.value, p.name, p.id))
    report.services.sort(key=lambda s: s.id)
    report.binaries.sort(key=lambda b: b.path)
    report.vulnerabilities.sort(key=lambda v: (-v.severity.rank, v.id, v.package))
    report.threats.sort(key=lambda t: (-t.risk_score, t.id))
    report.attack_chains.sort(key=lambda c: (-c.score, c.id))

    pkg_services: set[str] = {
        p for s in report.services if s.starts_automatically for p in s.packages
    }
    for b in report.binaries:
        if b.used_by:
            pkg_services.update(lnk.package for lnk in b.libraries if lnk.package)
    active = [v for v in report.vulnerabilities if v.status in _ACTIVE]
    severities = Counter(v.severity.value for v in active)
    decisions = Counter(t.ssvc.decision for t in report.threats if t.ssvc is not None)
    report.summary = Summary(
        packages=len(report.packages),
        boot_packages=len(pkg_services),
        services=len(report.services),
        boot_services=sum(1 for s in report.services if Activation.BOOT in s.activation),
        network_services=sum(1 for s in report.services if s.network_exposed),
        vulnerabilities=len(active),
        by_severity={s.value: severities.get(s.value, 0) for s in Severity},
        kev=sum(1 for v in active if v.kev is not None),
        threats=len(report.threats),
        act=decisions.get(SSVCDecision.ACT, 0),
        attend=decisions.get(SSVCDecision.ATTEND, 0),
        attack_chains=len(report.attack_chains),
        supply_chain_findings=len(report.supply_chain.findings),
    )
