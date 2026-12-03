"""``startup-sbom upload`` commands."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated

import typer

from startup_sbom.errors import NetworkError, OutputError

app = typer.Typer(
    help="Send reports to the systems that track them (Dependency-Track).",
    no_args_is_help=True,
)


@app.command("dtrack")
def dtrack_cmd(
    url: Annotated[
        str,
        typer.Option(
            "--url",
            help="Dependency-Track API base URL, https:// only, e.g. https://dtrack.example.com.",
        ),
    ],
    project: Annotated[str, typer.Option("--project", help="Project name.")],
    version: Annotated[str, typer.Option("--version", help="Project version.")],
    bom: Annotated[
        Path,
        typer.Option("--bom", help="CycloneDX SBOM to upload.", dir_okay=False),
    ] = Path("startup-sbom-out/sbom.cdx.json"),
    vex: Annotated[
        Path | None,
        typer.Option(
            "--vex",
            help="CycloneDX VEX (-f cdx-vex) to apply after the BOM is processed.",
            dir_okay=False,
        ),
    ] = None,
    auto_create: Annotated[
        bool,
        typer.Option("--auto-create/--no-auto-create", help="Create the project if missing."),
    ] = True,
    wait: Annotated[
        bool,
        typer.Option("--wait", help="Wait until Dependency-Track has processed the BOM."),
    ] = False,
    timeout: Annotated[
        float, typer.Option("--timeout", min=1.0, help="Seconds to wait for processing.")
    ] = 300.0,
) -> None:
    """Upload a CycloneDX SBOM (and VEX) to Dependency-Track.

    The API key comes from DTRACK_API_KEY and is sent only to the --url host.
    """
    from startup_sbom.upload.dtrack import API_KEY_ENV, DependencyTrackClient

    try:
        client = DependencyTrackClient(url, os.environ.get(API_KEY_ENV, ""))
        DependencyTrackClient.check_project(project, version)
        bom_data = DependencyTrackClient.read_document(bom, "bom")
        vex_data = DependencyTrackClient.read_document(vex, "vex") if vex else None
    except (OutputError, NetworkError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    with client:
        result = client.upload_bom(bom_data, project, version, auto_create=auto_create)
        typer.echo(f"uploaded BOM to {project} {version} (token {result.token or '-'})")
        if wait or vex_data is not None:
            client.wait(result, timeout)
            typer.echo("BOM processed")
        if vex_data is not None:
            client.upload_vex(vex_data, project, version)
            typer.echo(f"uploaded VEX to {project} {version}")
