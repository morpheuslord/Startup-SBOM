"""``startup-sbom policy`` commands and the ``--policy``/``--exceptions`` plumbing.

:class:`PolicyRun` is shared by ``scan`` and ``policy check`` so both load the
files, report problems and exit the same way.  Analysis modules are imported
inside the commands so ``startup-sbom --help`` stays fast.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from startup_sbom.errors import ExceptionsError, InputError, PolicyError
from startup_sbom.models import Report
from startup_sbom.policy.gate import FailOn, Gate

app = typer.Typer(
    help="Policy as code: list the rule fields, or check a saved report.json.",
    no_args_is_help=True,
)

PolicyOpt = Annotated[
    Path | None,
    typer.Option(
        "--policy",
        help="Policy file (startup-sbom.policy.yaml): rules that fail or warn on findings.",
        dir_okay=False,
    ),
]
ExceptionsOpt = Annotated[
    Path | None,
    typer.Option(
        "--exceptions",
        help=(
            "Risk-acceptance file (.startup-sbom-exceptions.yaml). Accepted findings stay in "
            "every report but are left out of --fail-on and the policy; expired or invalid "
            "exceptions exit 1."
        ),
        dir_okay=False,
    ),
]


class PolicyRun:
    """``--policy``/``--exceptions`` for one command: load early, apply, report on stderr."""

    def __init__(self, policy: Path | None, exceptions: Path | None, err: Console) -> None:
        from startup_sbom.cli import EXIT_POLICY, EXIT_USAGE  # cli imports this module
        from startup_sbom.policy.engine import PolicyEngine

        self.err = err
        try:
            self.engine = PolicyEngine.load(policy, exceptions)
        except ExceptionsError as exc:
            self._say(f"error: {exc}", "red")
            raise typer.Exit(EXIT_POLICY) from exc
        except PolicyError as exc:
            self._say(f"error: {exc}", "red")
            raise typer.Exit(EXIT_USAGE) from exc

    def apply(self, report: Report) -> None:
        """Evaluate the report (no-op without a policy or exceptions file)."""
        if self.engine is not None:
            self.engine.apply(report)

    def announce(self, report: Report) -> None:
        """Print why the verdict is not ``pass`` (also under ``--quiet``: it explains exit 1)."""
        p = report.policy
        if p is None or p.verdict == "pass":
            return
        style = "red" if p.verdict == "fail" else "yellow"
        for reason in p.reasons:
            self._say(f"policy {p.verdict}: {reason}", style)

    def _say(self, message: str, style: str) -> None:
        self.err.print(Text(message, style=style), highlight=False, soft_wrap=True)


@app.command("fields")
def fields_cmd() -> None:
    """Print the field vocabulary a rule's `when:` may use (Markdown table)."""
    from startup_sbom.policy.findings import Vocabulary

    sys.stdout.write(Vocabulary.markdown())


@app.command("check")
def check_cmd(
    report_json: Annotated[
        Path, typer.Argument(help="A native report.json written by `scan -f json`.")
    ],
    policy: PolicyOpt = None,
    exceptions: ExceptionsOpt = None,
    fail_on: Annotated[
        FailOn, typer.Option("--fail-on", help="Also exit 1 when findings reach this level.")
    ] = FailOn.none,
    formats: Annotated[
        list[str] | None,
        typer.Option(
            "--format", "-f", help="Re-render the report with the policy results (repeatable)."
        ),
    ] = None,
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Output directory for --format.")
    ] = Path("startup-sbom-out"),
) -> None:
    """Evaluate a policy and exceptions against a saved report; exit 1 when the gate fails."""
    from startup_sbom.cli import EXIT_POLICY, EXIT_USAGE
    from startup_sbom.report import FORMATS, write_reports
    from startup_sbom.report.console import policy_panel
    from startup_sbom.report.native import load_report

    err = Console(stderr=True)
    chosen = list(dict.fromkeys(formats or []))
    unknown = [f for f in chosen if f not in FORMATS]
    if unknown:
        raise typer.BadParameter(f"unknown format(s): {', '.join(unknown)}", param_hint="-f")
    if policy is None and exceptions is None and FailOn(fail_on) is FailOn.none:
        raise typer.BadParameter("give --policy, --exceptions and/or --fail-on")
    run = PolicyRun(policy, exceptions, err)
    try:
        report = load_report(report_json)
    except InputError as exc:
        err.print(f"error: {exc}", markup=False, highlight=False, soft_wrap=True)
        raise typer.Exit(EXIT_USAGE) from exc
    run.apply(report)
    if (panel := policy_panel(report)) is not None:
        Console().print(panel)
    if chosen:
        outputs = {f: output / FORMATS[f].default_filename for f in chosen}
        for path in write_reports(report, outputs):
            err.print(f"wrote {path}", markup=False, highlight=False, soft_wrap=True)
    run.announce(report)
    if Gate(fail_on).violated(report):
        raise typer.Exit(EXIT_POLICY)
