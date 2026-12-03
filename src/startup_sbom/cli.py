"""Command-line interface (``startup-sbom``)."""

from __future__ import annotations

import logging
import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer
from rich.console import Console
from typer.exceptions import TyperException

from startup_sbom import __version__
from startup_sbom.ai.redact import RedactMode
from startup_sbom.context import ScanOptions
from startup_sbom.errors import InputError, OutputError, StartupSBOMError, TargetError
from startup_sbom.log import configure_logging
from startup_sbom.models import Report
from startup_sbom.netcli import app as net_app
from startup_sbom.policy.cli import ExceptionsOpt, PolicyOpt, PolicyRun
from startup_sbom.policy.gate import FailOn, Gate
from startup_sbom.upload.cli import app as upload_app

if TYPE_CHECKING:
    from startup_sbom.enrich import Enrichment
    from startup_sbom.net import TlsTrust
    from startup_sbom.report import RenderOptions

log = logging.getLogger("startup_sbom")

EXIT_OK = 0
EXIT_POLICY = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3

app = typer.Typer(
    name="startup-sbom",
    help=(
        "Map what a Linux system or container runs at boot to the packages behind it, "
        "reverse vulnerabilities into concrete threats, chain attacks and trace "
        "supply-chain blast radius.  Read-only: nothing in the target is mounted or "
        "modified, and nothing is executed unless you opt into --mode chroot, which "
        "runs the target's own tools only inside an unprivileged, network-less sandbox."
    ),
    no_args_is_help=True,
    rich_markup_mode="rich",
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)
db_app = typer.Typer(help="Manage cached vulnerability intelligence (KEV, EPSS, OSV, vendor VEX).")
app.add_typer(db_app, name="db")
app.add_typer(upload_app, name="upload")
app.add_typer(net_app, name="net")


class Format(StrEnum):
    json = "json"
    cyclonedx = "cyclonedx"
    spdx = "spdx"
    spdx3 = "spdx3"
    sarif = "sarif"
    openvex = "openvex"
    cdx_vex = "cdx-vex"
    csaf_vex = "csaf-vex"
    markdown = "markdown"
    html = "html"
    dot = "dot"
    mermaid = "mermaid"
    pdf = "pdf"
    fixes = "fixes"
    defectdojo = "defectdojo"
    ocsf = "ocsf"


class Mode(StrEnum):
    static = "static"
    chroot = "chroot"
    auto = "auto"


class CdxSpec(StrEnum):
    v15 = "1.5"
    v16 = "1.6"
    v17 = "1.7"


class ConformanceProfile(StrEnum):
    ntia = "ntia"
    cisa = "cisa"
    bsi = "bsi-tr-03183"
    cra = "cra"


def _cache_dir() -> Path | None:
    value = os.environ.get("STARTUP_SBOM_CACHE_DIR")
    return Path(value) if value else None


CaBundleOpt = Annotated[
    Path | None,
    typer.Option(
        "--ca-bundle",
        help="PEM file of CAs to trust for HTTPS (env STARTUP_SBOM_CA_BUNDLE).",
        dir_okay=False,
    ),
]
SystemTrustOpt = Annotated[
    bool,
    typer.Option(
        "--system-trust",
        help="Trust the OS certificate store (needs the 'system-trust' extra; "
        "env STARTUP_SBOM_SYSTEM_TRUST=1).",
    ),
]


def _tls(ca_bundle: Path | None, system_trust: bool) -> TlsTrust:
    """TLS trust from the flags over the environment, checked before any work starts."""
    from startup_sbom.errors import NetworkError
    from startup_sbom.net import TlsTrust

    trust = TlsTrust.from_env().override(ca_bundle=ca_bundle, system=system_trust)
    try:
        trust.ssl_context()
    except NetworkError as exc:
        raise typer.BadParameter(str(exc), param_hint="--ca-bundle/--system-trust") from exc
    return trust


@app.command()
def scan(
    ctx: typer.Context,
    target: Annotated[
        str,
        typer.Argument(
            help=(
                "What to analyse: dir:PATH, host:, tar:FILE, docker-archive:FILE, "
                "oci-dir:DIR, oci-archive:FILE, docker:NAME, podman:NAME, nerdctl:NAME, "
                "registry:REF (pull over HTTPS without an engine). "
                "A bare existing path is auto-detected."
            ),
        ),
    ],
    formats: Annotated[
        list[Format] | None,
        typer.Option("--format", "-f", help="Report format to write (repeatable)."),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Output directory (default ./startup-sbom-out), or '-' for stdout.",
        ),
    ] = None,
    offline: Annotated[
        bool, typer.Option("--offline", help="No network access; use cached data only.")
    ] = False,
    platform: Annotated[
        str | None, typer.Option("--platform", help="Image platform, e.g. linux/arm64.")
    ] = None,
    sources: Annotated[
        str, typer.Option("--sources", help="Vulnerability sources: osv,arch,nvd or 'none'.")
    ] = "osv,arch",
    no_epss: Annotated[bool, typer.Option("--no-epss", help="Skip EPSS enrichment.")] = False,
    no_kev: Annotated[bool, typer.Option("--no-kev", help="Skip CISA KEV enrichment.")] = False,
    no_derivative_fallback: Annotated[
        bool,
        typer.Option(
            "--no-derivative-fallback",
            help="Do not match rolling Debian derivatives (Kali...) against Debian testing.",
        ),
    ] = False,
    vex_files: Annotated[
        list[Path] | None,
        typer.Option(
            "--vex",
            help="OpenVEX, CycloneDX VEX or CSAF 2.0 VEX to apply (repeatable; overrides vendor).",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    vendor_vex: Annotated[
        bool | None,
        typer.Option(
            "--vendor-vex/--no-vendor-vex",
            help="Apply Red Hat / SUSE CSAF VEX (default: when the distribution matches).",
        ),
    ] = None,
    no_eol: Annotated[bool, typer.Option("--no-eol", help="Skip end-of-life lookup.")] = False,
    no_language_packages: Annotated[
        bool, typer.Option("--no-language-packages", help="Skip Python/npm/Go/Java/Rust.")
    ] = False,
    no_link_analysis: Annotated[
        bool, typer.Option("--no-link-analysis", help="Skip ELF library reachability.")
    ] = False,
    integrity: Annotated[
        bool, typer.Option("--integrity", help="Verify file digests against package DBs.")
    ] = False,
    boot_timing: Annotated[
        Path | None,
        typer.Option(
            "--boot-timing",
            help="`systemd-analyze plot` SVG or `blame` output captured on the target.",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    prefetch_intel: Annotated[
        bool,
        typer.Option(
            "--prefetch-intel",
            help="Fetch advisories, exploit availability and write-ups for top findings.",
        ),
    ] = False,
    intel_max_cves: Annotated[
        int, typer.Option("--intel-max-cves", min=1, max=500, help="CVEs to prefetch.")
    ] = 25,
    intel_max_articles: Annotated[
        int, typer.Option("--intel-max-articles", min=0, max=20, help="Articles per CVE.")
    ] = 4,
    intel_budget: Annotated[
        float, typer.Option("--intel-budget", min=10.0, help="Prefetch time budget (seconds).")
    ] = 120.0,
    no_intel_articles: Annotated[
        bool,
        typer.Option("--no-intel-articles", help="Structured intel sources only, no articles."),
    ] = False,
    cdx_spec: Annotated[
        CdxSpec, typer.Option("--cdx-spec", help="CycloneDX spec version.")
    ] = CdxSpec.v16,
    vex_unreachable_not_affected: Annotated[
        bool,
        typer.Option(
            "--vex-unreachable-not-affected",
            help=(
                "Mark vulns with no execution path as not_affected in VEX "
                "(default: under_investigation)."
            ),
        ),
    ] = False,
    sign: Annotated[
        bool,
        typer.Option(
            "--sign",
            help=(
                "Sign each SBOM/VEX file keyless with Sigstore, writing <file>.sigstore.json "
                "next to it (needs the 'sign' extra and an OIDC identity)."
            ),
        ),
    ] = False,
    mode: Annotated[
        Mode,
        typer.Option(
            "--mode",
            help=(
                "static: read files only (default).  chroot: also run the target's own "
                "tools (loader, systemctl, package manager) inside an unprivileged, "
                "read-only, network-less bubblewrap sandbox to confirm what static "
                "analysis inferred.  auto: chroot when it is possible and safe."
            ),
        ),
    ] = Mode.static,
    live: Annotated[
        bool | None,
        typer.Option(
            "--live/--no-live",
            help="Live dashboard of stages, raw operations and findings (default: on a TTY).",
        ),
    ] = None,
    journal: Annotated[
        Path | None,
        typer.Option(
            "--journal",
            help="Write every stage, raw operation, digest and analyst note as JSON lines.",
        ),
    ] = None,
    ai_live: Annotated[
        bool,
        typer.Option(
            "--ai-live",
            help=(
                "Let an LLM comment on each stage while the scan runs (needs the 'ai' "
                "extra and a provider key; display-only, never changes the report)."
            ),
        ),
    ] = False,
    ai: Annotated[
        bool,
        typer.Option(
            "--ai",
            help=(
                "After the scan, run the grounded multi-agent AI assessment and store it "
                "in the report (same as `startup-sbom ai analyze`; needs the 'ai' extra)."
            ),
        ),
    ] = False,
    ai_provider: Annotated[
        str | None, typer.Option("--ai-provider", help="AI provider (auto-detected).")
    ] = None,
    ai_model: Annotated[
        str | None, typer.Option("--ai-model", help="AI model, provider:model-id.")
    ] = None,
    ai_profile: Annotated[
        str, typer.Option("--ai-profile", help="--ai cost profile: cheap | balanced | quality.")
    ] = "cheap",
    ai_audience: Annotated[
        str, typer.Option("--ai-audience", help="--ai audience: technical | executive.")
    ] = "technical",
    ai_max_cost: Annotated[
        float, typer.Option("--ai-max-cost", min=0.0, help="--ai spending cap in USD (0: none).")
    ] = 1.0,
    ai_budget: Annotated[
        float,
        typer.Option("--ai-budget", min=0.0, help="Live analyst spending cap in USD."),
    ] = 0.10,
    ai_redact: Annotated[
        RedactMode | None,
        typer.Option(
            "--ai-redact",
            help="Mask file paths, package identities or both before anything is sent "
            "to the AI provider (--ai and --ai-live).",
        ),
    ] = None,
    ca_bundle: CaBundleOpt = None,
    system_trust: SystemTrustOpt = False,
    no_cvss_impact_gate: Annotated[
        bool,
        typer.Option(
            "--no-cvss-impact-gate",
            help="Let confidentiality-only (I:N/A:N) flaws count as code execution.",
        ),
    ] = False,
    result_cache: Annotated[
        bool,
        typer.Option(
            "--result-cache",
            help=(
                "Reuse the stored inventory of an archive or image scanned before (same "
                "content, tool version and inventory options) and only re-run matching."
            ),
        ),
    ] = False,
    fail_on: Annotated[
        FailOn, typer.Option("--fail-on", help="Exit 1 when findings reach this level.")
    ] = FailOn.none,
    policy: PolicyOpt = None,
    exceptions: ExceptionsOpt = None,
    sbom: Annotated[
        Path | None,
        typer.Option(
            "--sbom",
            help=(
                "Enrich this CycloneDX 1.4-1.7 / SPDX 2.3 / SPDX 3.0.1 JSON SBOM: -f cyclonedx "
                "keeps every component of it and adds the scan's findings (default -f cyclonedx)."
            ),
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    profiles: Annotated[
        list[ConformanceProfile] | None,
        typer.Option(
            "--profile",
            help=(
                "Check the SBOM(s) against a conformance profile and write conformance.json "
                "and conformance.md (repeatable)."
            ),
        ),
    ] = None,
    profile_strict: Annotated[
        bool,
        typer.Option(
            "--profile-strict",
            help="Exit 1 when a MUST requirement that an analysed SBOM could meet is not met.",
        ),
    ] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="No console summary.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="More detail.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Debug logging and tracebacks.")] = False,
) -> None:
    """Scan a root filesystem, image or container."""
    from startup_sbom.pipeline import scan as run_scan
    from startup_sbom.report import RenderOptions

    configure_logging(verbose=verbose, debug=debug, quiet=quiet)
    enrichment = _load_enrichment(ctx, sbom)
    chosen = _chosen_formats(
        formats, output, enrichment, profiles, profile_strict, sign=sign, offline=offline
    )
    _check_vex(vex_files)
    options = ScanOptions(
        offline=offline,
        vuln_sources=_vuln_sources(sources),
        nvd_api_key=os.environ.get("NVD_API_KEY") or None,
        epss=not no_epss,
        kev=not no_kev,
        derivative_fallback=not no_derivative_fallback,
        vex_files=tuple(vex_files or ()),
        vendor_vex=vendor_vex,
        eol=not no_eol,
        cache_dir=_cache_dir(),
        language_packages=not no_language_packages,
        link_analysis=not no_link_analysis,
        integrity_check=integrity,
        platform=platform,
        boot_timing_file=boot_timing,
        vex_not_affected_unreachable=vex_unreachable_not_affected,
        prefetch_intel=prefetch_intel,
        intel_max_cves=intel_max_cves,
        intel_max_articles=intel_max_articles,
        intel_budget=intel_budget,
        intel_articles=not no_intel_articles,
        mode=mode.value,
        cvss_impact_gate=not no_cvss_impact_gate,
        result_cache=result_cache,
        tls=_tls(ca_bundle, system_trust),
    )
    err = Console(stderr=True)
    policy_run = PolicyRun(policy, exceptions, err)  # invalid files fail before the scan
    if quiet or live is False:
        display = "none"
    elif live:
        display = "live"  # degrades to plain lines when stderr is not a terminal
    else:
        display = "live" if err.is_terminal else "none"
    analyst_notes: list[tuple[str, str]] = []
    if display != "none" or journal is not None or ai_live:
        report, analyst_notes = _scan_with_dashboard(
            target,
            options,
            err,
            journal=journal,
            ai_live=ai_live,
            ai_provider=ai_provider,
            ai_model=ai_model,
            ai_budget=ai_budget,
            ai_redact=ai_redact,
            strict=debug,
            display=display,
        )
    else:
        report = run_scan(target, options, strict=debug)
    if ai:
        _ai_assessment(
            report,
            err,
            quiet=quiet,
            provider=ai_provider,
            model=ai_model,
            profile=ai_profile,
            audience=ai_audience,
            max_cost=ai_max_cost,
            redact=ai_redact,
        )

    if enrichment is not None:
        summary = enrichment.attach(report)
        if not quiet:
            err.print(f"enrich: {summary.text()}", markup=False, highlight=False)
    policy_run.apply(report)
    render_opts = RenderOptions(
        cdx_spec=cdx_spec.value,
        vex_not_affected_unreachable=vex_unreachable_not_affected,
        overlay=enrichment,
    )
    _emit(
        report,
        chosen,
        output,
        render_opts,
        quiet=quiet,
        verbose=verbose,
        notes=analyst_notes,
        sign=sign,
    )
    _gate(
        report,
        chosen,
        output,
        render_opts,
        policy_run,
        fail_on=fail_on,
        profiles=profiles,
        profile_strict=profile_strict,
        quiet=quiet,
    )


@app.command()
def rematch(
    ctx: typer.Context,
    report_json: Annotated[
        Path, typer.Argument(metavar="REPORT", help="Native report.json written by a scan.")
    ],
    formats: Annotated[
        list[Format] | None,
        typer.Option("--format", "-f", help="Report format to write (repeatable)."),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Output directory (default ./startup-sbom-out), or '-' for stdout.",
        ),
    ] = None,
    offline: Annotated[
        bool, typer.Option("--offline", help="No network access; use cached data only.")
    ] = False,
    sources: Annotated[
        str, typer.Option("--sources", help="Vulnerability sources: osv,arch,nvd or 'none'.")
    ] = "osv,arch",
    no_epss: Annotated[bool, typer.Option("--no-epss", help="Skip EPSS enrichment.")] = False,
    no_kev: Annotated[bool, typer.Option("--no-kev", help="Skip CISA KEV enrichment.")] = False,
    no_derivative_fallback: Annotated[
        bool,
        typer.Option(
            "--no-derivative-fallback",
            help="Do not match rolling Debian derivatives (Kali...) against Debian testing.",
        ),
    ] = False,
    vex_files: Annotated[
        list[Path] | None,
        typer.Option(
            "--vex",
            help="OpenVEX, CycloneDX VEX or CSAF 2.0 VEX to apply (repeatable; overrides vendor).",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    vendor_vex: Annotated[
        bool | None,
        typer.Option(
            "--vendor-vex/--no-vendor-vex",
            help="Apply Red Hat / SUSE CSAF VEX (default: when the distribution matches).",
        ),
    ] = None,
    no_eol: Annotated[bool, typer.Option("--no-eol", help="Skip end-of-life lookup.")] = False,
    prefetch_intel: Annotated[
        bool,
        typer.Option(
            "--prefetch-intel",
            help="Fetch advisories, exploit availability and write-ups for top findings.",
        ),
    ] = False,
    cdx_spec: Annotated[
        CdxSpec, typer.Option("--cdx-spec", help="CycloneDX spec version.")
    ] = CdxSpec.v16,
    vex_unreachable_not_affected: Annotated[
        bool,
        typer.Option(
            "--vex-unreachable-not-affected",
            help="Mark vulns with no execution path as not_affected in VEX.",
        ),
    ] = False,
    no_cvss_impact_gate: Annotated[
        bool,
        typer.Option(
            "--no-cvss-impact-gate",
            help="Let confidentiality-only (I:N/A:N) flaws count as code execution.",
        ),
    ] = False,
    sbom: Annotated[
        Path | None,
        typer.Option(
            "--sbom",
            help="Enrich this SBOM from another tool, as in `scan --sbom` (default -f cyclonedx).",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    policy: PolicyOpt = None,
    exceptions: ExceptionsOpt = None,
    profiles: Annotated[
        list[ConformanceProfile] | None,
        typer.Option(
            "--profile",
            help=(
                "Check the SBOM(s) against a conformance profile and write conformance.json "
                "and conformance.md (repeatable)."
            ),
        ),
    ] = None,
    profile_strict: Annotated[
        bool,
        typer.Option(
            "--profile-strict",
            help="Exit 1 when a MUST requirement that an analysed SBOM could meet is not met.",
        ),
    ] = False,
    fail_on: Annotated[
        FailOn, typer.Option("--fail-on", help="Exit 1 when findings reach this level.")
    ] = FailOn.none,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="No console summary.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="More detail.")] = False,
    ca_bundle: CaBundleOpt = None,
    system_trust: SystemTrustOpt = False,
    debug: Annotated[bool, typer.Option("--debug", help="Debug logging and tracebacks.")] = False,
) -> None:
    """Re-check a stored report against current vulnerability data, without the target.

    Reloads the inventory of REPORT and re-runs only vulnerability matching,
    enrichment, EOL, supply-chain reach, threats, SSVC and attack chains.
    """
    from startup_sbom.pipeline import rematch as run_rematch
    from startup_sbom.report import RenderOptions
    from startup_sbom.report.native import load_report

    configure_logging(verbose=verbose, debug=debug, quiet=quiet)
    enrichment = _load_enrichment(ctx, sbom)
    chosen = _chosen_formats(formats, output, enrichment, profiles, profile_strict)
    _check_vex(vex_files)
    options = ScanOptions(
        offline=offline,
        vuln_sources=_vuln_sources(sources),
        nvd_api_key=os.environ.get("NVD_API_KEY") or None,
        epss=not no_epss,
        kev=not no_kev,
        derivative_fallback=not no_derivative_fallback,
        vex_files=tuple(vex_files or ()),
        vendor_vex=vendor_vex,
        eol=not no_eol,
        cache_dir=_cache_dir(),
        vex_not_affected_unreachable=vex_unreachable_not_affected,
        prefetch_intel=prefetch_intel,
        cvss_impact_gate=not no_cvss_impact_gate,
        tls=_tls(ca_bundle, system_trust),
    )
    err = Console(stderr=True)
    policy_run = PolicyRun(policy, exceptions, err)  # invalid files fail before any work
    report = run_rematch(load_report(report_json), options, strict=debug)
    if enrichment is not None:
        summary = enrichment.attach(report)
        if not quiet:
            err.print(f"enrich: {summary.text()}", markup=False, highlight=False)
    policy_run.apply(report)
    render_opts = RenderOptions(
        cdx_spec=cdx_spec.value,
        vex_not_affected_unreachable=vex_unreachable_not_affected,
        overlay=enrichment,
    )
    _emit(report, chosen, output, render_opts, quiet=quiet, verbose=verbose)
    _gate(
        report,
        chosen,
        output,
        render_opts,
        policy_run,
        fail_on=fail_on,
        profiles=profiles,
        profile_strict=profile_strict,
        quiet=quiet,
    )


def _chosen_formats(
    formats: list[Format] | None,
    output: str | None,
    enrichment: Enrichment | None = None,
    profiles: list[ConformanceProfile] | None = None,
    profile_strict: bool = False,
    *,
    sign: bool = False,
    offline: bool = False,
) -> list[Format]:
    """The requested formats (CycloneDX by default with ``--sbom``), checked against ``-o``
    and, with ``--sign``, against what can be signed."""
    chosen = list(dict.fromkeys(formats or ([Format.cyclonedx] if enrichment else [])))
    if output == "-" and len(chosen) != 1:
        raise typer.BadParameter("'-o -' requires exactly one --format", param_hint="--output")
    if output == "-" and chosen[0] is Format.fixes:
        raise typer.BadParameter("'-f fixes' writes a directory; use -o DIR", param_hint="--output")
    if profile_strict and not profiles:
        raise typer.BadParameter("--profile-strict needs --profile", param_hint="--profile-strict")
    if profiles and output == "-":
        raise typer.BadParameter("--profile writes files; use -o DIR", param_hint="--profile")
    missing = [f.value for f in chosen if f.value not in _available_formats()]
    if missing:
        raise typer.BadParameter(
            f"format(s) not available in this installation: {', '.join(missing)}"
        )
    if sign:
        from startup_sbom.report.sign import ReportSigner

        try:
            ReportSigner.preflight(
                [f.value for f in chosen], offline=offline, to_stdout=output == "-"
            )
        except OutputError as exc:
            raise typer.BadParameter(str(exc), param_hint="--sign") from exc
    return chosen


def _gate(
    report: Report,
    chosen: list[Format],
    output: str | None,
    render_opts: RenderOptions,
    policy_run: PolicyRun,
    *,
    fail_on: FailOn,
    profiles: list[ConformanceProfile] | None,
    profile_strict: bool,
    quiet: bool,
) -> None:
    """Conformance files, the policy verdict and the exit code, after the reports are out."""
    err = Console(stderr=True)
    conformance_failed = False
    if profiles:
        from startup_sbom.conformance import evaluate

        result = evaluate(
            report, [p.value for p in profiles], [f.value for f in chosen], render_opts
        )
        lines = [f"wrote {p}" for p in result.write(Path(output or "startup-sbom-out"))]
        conformance_failed = profile_strict and bool(result.strict_failures)
        if not quiet:
            lines += result.failure_lines() if profile_strict else []
            for line in lines:
                err.print(line, markup=False, highlight=False)

    policy_run.announce(report)
    if policy_violated(report, fail_on) or conformance_failed:
        raise typer.Exit(EXIT_POLICY)


def _check_vex(vex_files: list[Path] | None) -> None:
    """Refuse unreadable ``--vex`` documents before any work starts."""
    from startup_sbom.vulns.vex import VexDocument

    for path in vex_files or []:
        try:
            VexDocument.load(path)
        except StartupSBOMError as exc:
            raise typer.BadParameter(str(exc), param_hint="--vex") from exc


def _vuln_sources(sources: str) -> tuple[str, ...]:
    """``--sources osv,arch`` as a tuple (``none`` disables matching)."""
    chosen = tuple(s for s in (x.strip().lower() for x in sources.split(",")) if s and s != "none")
    unknown = set(chosen) - {"osv", "arch", "nvd"}
    if unknown:
        raise typer.BadParameter(f"unknown source(s): {', '.join(sorted(unknown))}")
    return chosen


def _emit(
    report: Report,
    chosen: list[Format],
    output: str | None,
    render_opts: RenderOptions,
    *,
    quiet: bool,
    verbose: bool,
    notes: list[tuple[str, str]] | None = None,
    sign: bool = False,
) -> None:
    """Print the console summary and write the chosen formats (``-o -``: stdout).

    With ``sign``, each written SBOM/VEX file also gets a ``.sigstore.json`` bundle."""
    from startup_sbom.report import FORMATS, print_console, render, write_reports

    if output == "-":
        if chosen[0] is Format.pdf:
            from startup_sbom.report import render_bytes

            sys.stdout.buffer.write(render_bytes(report, "pdf", render_opts))
            sys.stdout.buffer.flush()
        else:
            sys.stdout.write(render(report, chosen[0].value, render_opts))
            sys.stdout.flush()
        return
    if not quiet:
        print_console(report, Console(), verbose=verbose)
        _print_analyst_notes(notes or [], Console())
    if chosen:
        out_dir = Path(output or "startup-sbom-out")
        outputs = {f.value: out_dir / FORMATS[f.value].default_filename for f in chosen}
        written = write_reports(report, outputs, render_opts)
        if sign:
            from startup_sbom.report.sign import ReportSigner

            written += ReportSigner().sign_reports(outputs)
        if not quiet:
            err = Console(stderr=True)
            for path in written:
                err.print(f"wrote {path}", markup=False, highlight=False)


def _load_enrichment(ctx: typer.Context, sbom: Path | None) -> Enrichment | None:
    """The input SBOM of ``--sbom`` (required by ``enrich``), read before the scan starts."""
    if sbom is None:
        if ctx.info_name == "enrich":
            raise typer.BadParameter("enrich needs the SBOM to enrich", param_hint="--sbom")
        return None
    from startup_sbom.enrich import Enrichment

    try:
        return Enrichment.load(sbom)
    except InputError as exc:
        raise typer.BadParameter(str(exc), param_hint="--sbom") from exc


app.command(
    "enrich",
    help=(
        "Enrich an SBOM from another tool (Syft, Trivy...): scan TARGET and write a "
        "CycloneDX SBOM that keeps every input component and adds reachability, "
        "triggers, exposure, SSVC, attack chains, services and vulnerabilities. "
        "Takes every `scan` option; --sbom is required."
    ),
)(scan)


def _scan_with_dashboard(
    target: str,
    options: ScanOptions,
    err: Console,
    *,
    journal: Path | None,
    ai_live: bool,
    ai_provider: str | None,
    ai_model: str | None,
    ai_budget: float,
    strict: bool,
    display: str = "auto",
    ai_redact: RedactMode | None = None,
) -> tuple[Report, list[tuple[str, str]]]:
    """Run the scan behind the live dashboard, optionally narrated by the live analyst."""
    from startup_sbom.dashboard import ScanDashboard
    from startup_sbom.pipeline import ActivityEvent
    from startup_sbom.pipeline import scan as run_scan

    analyst = None
    if ai_live:
        if options.offline:
            raise typer.BadParameter("--ai-live needs network access", param_hint="--offline")
        try:
            from startup_sbom.ai.live import LiveAnalyst

            analyst = LiveAnalyst(
                lambda e: None,  # replaced below once the dashboard exists
                provider=ai_provider,
                model=ai_model,
                max_cost_usd=ai_budget,
                redact=ai_redact,
            )
        except StartupSBOMError as exc:
            raise typer.BadParameter(str(exc), param_hint="--ai-live") from exc
    with ScanDashboard(
        target,
        err,
        journal=journal,
        analyst=analyst.label if analyst else None,
        display=display,
    ) as board:

        def on_activity(event: ActivityEvent) -> None:
            board.activity(event)
            if analyst is not None:
                analyst.feed(event)

        if analyst is not None:
            analyst.sink = board.analyst_event
            analyst.start()
        try:
            report = run_scan(
                target, options, progress=board.progress, activity=on_activity, strict=strict
            )
        except BaseException:
            if analyst is not None:
                analyst.cancel()
            raise
        if analyst is not None:
            analyst.close()
    notes = list(analyst.commentary) if analyst is not None else []
    if analyst is not None and analyst.error:
        report.warnings.append(f"live analyst stopped: {analyst.error}")
    return report, notes


def _ai_assessment(
    report: Report,
    err: Console,
    *,
    quiet: bool,
    provider: str | None,
    model: str | None,
    profile: str,
    audience: str,
    max_cost: float,
    redact: RedactMode | None = None,
) -> None:
    """Run the post-scan AI assessment into ``report.ai``; a failure never sinks the scan."""
    from rich.text import Text

    from startup_sbom.textsafe import safe

    if report.metadata.coverage.offline:
        raise typer.BadParameter("--ai needs network access", param_hint="--offline")

    def note(message: str) -> None:
        if not quiet:
            err.print(Text(f"ai: {safe(message, 300)}", style="magenta"), highlight=False)

    try:
        from startup_sbom.ai import analyze

        report.ai = analyze(
            report,
            provider=provider,
            model=model,
            profile=profile,
            audience=audience,
            max_cost_usd=max_cost if max_cost > 0 else None,
            stream=note,
            redact=redact,
        )
    except StartupSBOMError as exc:
        message = f"AI assessment failed: {exc}"
        report.warnings.append(safe(message, 500))
        err.print(Text(message, style="yellow"), highlight=False)


def _print_analyst_notes(notes: list[tuple[str, str]], console: Console) -> None:
    from rich.text import Text

    from startup_sbom.textsafe import safe

    if not notes:
        return
    console.print(Text("\nLive analyst notes (model commentary, not part of the report)", "bold"))
    for stage, text in notes:
        line = Text(f"  {safe(stage, 80)}: ", style="magenta")
        line.append(safe(text, 1500))
        console.print(line)


def policy_violated(report: Report, fail_on: FailOn | str) -> bool:
    """Whether ``report`` fails the CI gate: ``--fail-on`` (minus accepted risk) or the policy."""
    return Gate(fail_on).violated(report)


@db_app.command("update")
def db_update(
    osv: Annotated[
        str | None,
        typer.Option(
            "--osv",
            help="Also mirror OSV bulk exports for offline scans: a comma list of base "
            "ecosystems (Debian,PyPI,...), 'redistributable' or 'all'.",
        ),
    ] = None,
    eol: Annotated[
        bool, typer.Option("--eol", help="Also cache every endoflife.date product.")
    ] = False,
    arch: Annotated[bool, typer.Option("--arch", help="Also cache the Arch tracker.")] = False,
    vendor_vex: Annotated[
        bool,
        typer.Option(
            "--vendor-vex/--no-vendor-vex",
            help="Also refresh the Red Hat / SUSE VEX indexes and cached VEX documents.",
        ),
    ] = True,
    ca_bundle: CaBundleOpt = None,
    system_trust: SystemTrustOpt = False,
) -> None:
    """Download/refresh KEV, EPSS and vendor VEX feeds (optionally OSV, EOL, Arch)."""
    from startup_sbom.net import HttpClient
    from startup_sbom.vulns import update_feeds
    from startup_sbom.vulns.osvmirror import parse_selection

    configure_logging()
    try:
        ecosystems = parse_selection(osv) if osv else []
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--osv") from exc
    trust = _tls(ca_bundle, system_trust)
    with HttpClient(cache_dir=_cache_dir(), trust=trust) as http:
        status = update_feeds(http, arch=arch, osv=ecosystems, eol=eol, vendor_vex=vendor_vex)
        for name, state in sorted(status.items()):
            typer.echo(f"{name}: {state}")


@db_app.command("export")
def db_export(
    bundle: Annotated[
        Path,
        typer.Option("--bundle", help="Bundle file to write (intel.tar.zst).", dir_okay=False),
    ],
) -> None:
    """Pack the cache into an offline intel bundle for air-gapped machines."""
    from startup_sbom.net import default_cache_dir
    from startup_sbom.vulns.bundle import OfflineBundle

    configure_logging()
    manifest = OfflineBundle(_cache_dir() or default_cache_dir()).export(bundle)
    typer.echo(f"wrote {bundle}: {len(manifest.files)} files, {manifest.total_bytes / 1e6:.1f} MB")
    for source, count in sorted(manifest.sources.items()):
        typer.echo(f"  {source}: {count} entries")


@db_app.command("import")
def db_import(
    bundle: Annotated[
        Path,
        typer.Argument(help="Bundle made by `db export`.", exists=True, dir_okay=False),
    ],
    sha256: Annotated[
        str | None,
        typer.Option("--sha256", help="Refuse the bundle unless its SHA-256 matches."),
    ] = None,
) -> None:
    """Verify an offline intel bundle and load it into the cache (no network needed)."""
    from startup_sbom.net import default_cache_dir
    from startup_sbom.vulns.bundle import OfflineBundle

    configure_logging()
    manifest = OfflineBundle(_cache_dir() or default_cache_dir()).import_bundle(
        bundle, expect_sha256=sha256
    )
    typer.echo(
        f"imported {len(manifest.files)} files ({manifest.total_bytes / 1e6:.1f} MB) "
        f"from a bundle created {manifest.created or 'at an unknown time'}"
    )


@db_app.command("status")
def db_status() -> None:
    """Show cache location and feed freshness."""
    from startup_sbom.net import HttpClient, default_cache_dir
    from startup_sbom.vulns import feed_status

    configure_logging()
    with HttpClient(offline=True, cache_dir=_cache_dir()) as http:
        typer.echo(f"cache: {_cache_dir() or default_cache_dir()}")
        for name, state in sorted(feed_status(http).items()):
            typer.echo(f"{name}: {state}")


@db_app.command("clear")
def db_clear() -> None:
    """Delete the HTTP cache."""
    import shutil

    from startup_sbom.net import default_cache_dir

    target = (_cache_dir() or default_cache_dir()) / "http"
    if target.is_dir():
        shutil.rmtree(target)
    typer.echo(f"cleared {target}")


@app.command()
def schema() -> None:
    """Print the JSON Schema of the native report."""
    from startup_sbom.report import json_schema

    sys.stdout.write(json_schema() + "\n")


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(f"startup-sbom {__version__}")


def _available_formats() -> set[str]:
    from startup_sbom.report import FORMATS

    return set(FORMATS)


@app.command()
def tui(
    report: Annotated[
        Path | None,
        typer.Option("--report", help="Open an existing report.json instead of scanning."),
    ] = None,
    target: Annotated[str | None, typer.Argument(help="Pre-select a scan target.")] = None,
) -> None:
    """Interactive terminal UI for scanning and browsing results."""
    try:
        from startup_sbom.tui import run as run_tui
    except ImportError as exc:  # pragma: no cover - optional extra
        Console(stderr=True).print(
            "the TUI needs the optional extra: pip install 'startup-sbom[tui]'",
            markup=False,
        )
        raise typer.Exit(EXIT_USAGE) from exc
    run_tui(report_path=report, target=target)


def _mount_core_apps() -> None:
    """Attach the policy and diff commands (their modules hold the logic)."""
    from startup_sbom.diff.command import diff_cmd
    from startup_sbom.policy.cli import app as policy_app

    app.add_typer(policy_app, name="policy")
    app.command("diff")(diff_cmd)


def _mount_optional_apps() -> None:
    """Attach subsystem CLIs that may still be absent in partial installs."""
    try:
        from startup_sbom.intel.cli import app as intel_app
    except ImportError:  # pragma: no cover
        pass
    else:
        app.add_typer(intel_app, name="intel", help="Look up and cache CVE intelligence.")
    try:
        from startup_sbom.ai.cli import app as ai_app
    except ImportError:  # pragma: no cover
        pass
    else:
        app.add_typer(ai_app, name="ai", help="AI analysis, MCP and agent servers.")


_mount_core_apps()
_mount_optional_apps()


def main() -> None:
    """Console-script entry point with stable exit codes."""
    try:
        # Without standalone mode click *returns* the code of a raised typer.Exit.
        code = app(standalone_mode=False)
    except typer.Exit as exc:
        sys.exit(exc.exit_code)
    except (typer.Abort, KeyboardInterrupt):
        Console(stderr=True).print("aborted", markup=False)
        sys.exit(130)
    except TargetError as exc:  # InputError included: both are usage errors
        Console(stderr=True).print(f"error: {exc}", markup=False, highlight=False)
        sys.exit(EXIT_USAGE)
    except StartupSBOMError as exc:
        Console(stderr=True).print(f"error: {exc}", markup=False, highlight=False)
        sys.exit(EXIT_INTERNAL)
    except TyperException as exc:  # usage errors from Typer's bundled click
        show = getattr(exc, "show", None)
        if callable(show):
            show()
        else:
            Console(stderr=True).print(f"error: {exc}", markup=False, highlight=False)
        sys.exit(EXIT_USAGE)
    except Exception as exc:
        if log.isEnabledFor(logging.DEBUG):
            raise
        Console(stderr=True).print(
            f"internal error: {type(exc).__name__}: {exc} (re-run with --debug)",
            markup=False,
            highlight=False,
        )
        sys.exit(EXIT_INTERNAL)
    sys.exit(code if isinstance(code, int) else EXIT_OK)
