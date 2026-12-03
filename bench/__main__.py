"""``python -m bench``: pin, run and render the public benchmark."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer

from bench.config import PINS_PATH, Pins
from bench.docker import Docker
from bench.render import DOCS_PAGE, MarkdownReport
from bench.results import RESULTS_PATH, ResultStore
from bench.runner import BenchRunner
from bench.scanners import Workspace

app = typer.Typer(
    name="bench",
    help="Reproducible Startup-SBOM vs Trivy vs Grype benchmark.",
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)

PinsOption = Annotated[Path, typer.Option("--pins", help="Pinned inputs (JSON).")]
ResultsOption = Annotated[Path, typer.Option("--results", help="Results directory.")]


@app.command()
def pin(
    pins: PinsOption = PINS_PATH,
    tools: Annotated[
        bool, typer.Option("--tools", help="Also re-resolve the scanner image tags.")
    ] = False,
) -> None:
    """Re-resolve every image tag to the digest it points at today."""
    current = Pins.load(pins)
    current.refreshed(Docker(current.platform), tools=tools).save(pins)
    typer.echo(f"pinned {len(current.images)} images in {pins}")


@app.command()
def run(
    work_dir: Annotated[
        Path, typer.Option("--work-dir", help="Scratch space for archives, caches, raw output.")
    ],
    image: Annotated[
        list[str] | None, typer.Option("--image", "-i", help="Only this image (repeatable).")
    ] = None,
    pins: PinsOption = PINS_PATH,
    results: ResultsOption = RESULTS_PATH,
    date: Annotated[str | None, typer.Option("--date", help="Result folder name.")] = None,
    labels_per_tool: Annotated[
        int, typer.Option("--labels-per-tool", min=0, max=100, help="FP sample per tool.")
    ] = 5,
    keep_archives: Annotated[bool, typer.Option("--keep-archives")] = False,
    no_prepare: Annotated[
        bool, typer.Option("--no-prepare", help="Reuse the cached tool databases as they are.")
    ] = False,
) -> None:
    """Scan the pinned images with every tool and write the result files."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    current = Pins.load(pins)
    try:
        selected = current.select(image)
    except KeyError as exc:
        raise typer.BadParameter(f"unknown image {exc}", param_hint="--image") from exc
    runner = BenchRunner(
        current,
        Workspace(work_dir.resolve()),
        ResultStore(results),
        labels_per_tool=labels_per_tool,
        keep_archives=keep_archives,
        prepare=not no_prepare,
    )
    done = runner.run(selected, date)
    typer.echo(f"results in {results / done}")


@app.command()
def render(
    results: ResultsOption = RESULTS_PATH,
    date: Annotated[
        str | None, typer.Option("--date", help="Run to render (default: latest).")
    ] = None,
    output: Annotated[Path, typer.Option("--output", "-o", help="Markdown page.")] = DOCS_PAGE,
) -> None:
    """Write the docs page from a run's result files."""
    store = ResultStore(results)
    chosen = date or store.latest()
    output.write_text(MarkdownReport.from_store(store, chosen).render(), encoding="utf-8")
    typer.echo(f"wrote {output} from {results / chosen}")


if __name__ == "__main__":
    app()
