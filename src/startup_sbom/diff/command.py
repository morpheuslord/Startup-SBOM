"""``startup-sbom diff OLD.json NEW.json``: registered on the main app by ``cli.py``."""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from startup_sbom.policy.gate import FailOn


class DiffFormatName(StrEnum):
    markdown = "markdown"
    json = "json"


def diff_cmd(
    old: Annotated[Path, typer.Argument(help="Baseline report.json (e.g. from main).")],
    new: Annotated[Path, typer.Argument(help="Report.json to compare (e.g. from the PR).")],
    formats: Annotated[
        list[DiffFormatName] | None,
        typer.Option("--format", "-f", help="markdown (default) and/or json (repeatable)."),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Directory for diff.md / diff.json; '-' or omitted prints one format to stdout.",
        ),
    ] = None,
    fail_on_new: Annotated[
        FailOn,
        typer.Option(
            "--fail-on-new",
            help=(
                "Exit 1 when a *new* vulnerability reaches this severity, or a threat's SSVC "
                "decision is new or raised to this level. Accepted risk does not count."
            ),
        ),
    ] = FailOn.none,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="No 'wrote …' lines.")] = False,
) -> None:
    """Compare two native reports: new chains, services, vulnerabilities, regressions."""
    from startup_sbom.cli import EXIT_POLICY, EXIT_USAGE
    from startup_sbom.diff.engine import ReportDiffer
    from startup_sbom.diff.render import DIFF_FORMATS
    from startup_sbom.errors import InputError
    from startup_sbom.policy.gate import Gate
    from startup_sbom.report.native import load_report
    from startup_sbom.report.writer import atomic_write

    err = Console(stderr=True)
    chosen = list(dict.fromkeys(formats or [DiffFormatName.markdown]))
    to_stdout = output in (None, "-")
    if to_stdout and len(chosen) != 1:
        raise typer.BadParameter("printing to stdout needs exactly one --format", param_hint="-o")
    try:
        before, after = load_report(old), load_report(new)
    except InputError as exc:
        err.print(f"error: {exc}", markup=False, highlight=False, soft_wrap=True)
        raise typer.Exit(EXIT_USAGE) from exc

    differ = ReportDiffer(before, after)
    diff = differ.diff()
    if to_stdout:
        sys.stdout.write(DIFF_FORMATS[chosen[0].value].render(diff))
        sys.stdout.flush()
    else:
        out_dir = Path(str(output))
        rendered = [
            (out_dir / DIFF_FORMATS[f.value].default_filename, DIFF_FORMATS[f.value].render(diff))
            for f in chosen
        ]
        for path, text in rendered:
            atomic_write(path, text)
            if not quiet:
                err.print(f"wrote {path}", markup=False, highlight=False, soft_wrap=True)

    gate = Gate(fail_on_new)
    if gate.reached(
        after,
        vulnerabilities=differ.new_vulnerabilities(),
        threats=differ.new_or_escalated_threats(),
    ):
        err.print(
            f"diff: new findings reach --fail-on-new {gate.level.value}",
            markup=False,
            highlight=False,
        )
        raise typer.Exit(EXIT_POLICY)
