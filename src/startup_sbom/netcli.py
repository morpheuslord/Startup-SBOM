"""``startup-sbom net``: the outbound allow-list, printed for firewall and proxy teams.

The table comes straight from :data:`startup_sbom.net.ENDPOINTS`, the same data the
HTTP client enforces, and the host list in SECURITY.md is generated from it
(``startup-sbom net hosts --markdown``), so the three cannot drift apart.
"""

from __future__ import annotations

import json
import sys
from typing import Annotated, Any

import typer

#: Destinations the user names on the command line; allowed for that one command only.
PER_COMMAND = (
    "Per command only (never global): scan registry:<ref> may also reach that registry "
    "below /v2/, the token endpoint it advertises, and digest-verified blob redirects."
)

app = typer.Typer(help="Outbound network access: the HTTPS allow-list.", no_args_is_help=True)


def endpoint_rows() -> list[dict[str, Any]]:
    """One row per allow-listed destination (HTTPS, port 443 only)."""
    from startup_sbom.net import ENDPOINTS

    return [
        {
            "host": e.host,
            "port": 443,
            "paths": list(e.paths) or ["/"],
            "path_restricted": bool(e.paths),
            "purpose": e.purpose,
            "enabled_by": e.enabled_by,
        }
        for e in ENDPOINTS
    ]


def hosts_markdown(indent: str = "") -> str:
    """The allow-list as a Markdown table (``indent`` nests it inside a list item)."""
    lines = ["| Host (HTTPS, port 443) | Paths | Purpose | Enabled by |", "|---|---|---|---|"]
    for row in endpoint_rows():
        paths = ", ".join(f"`{p}`" for p in row["paths"]) if row["path_restricted"] else "any"
        lines.append(f"| `{row['host']}` | {paths} | {row['purpose']} | {row['enabled_by']} |")
    return "\n".join(indent + line for line in lines) + "\n"


@app.command("hosts")
def hosts(
    as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False,
    markdown: Annotated[
        bool, typer.Option("--markdown", help="Markdown table (the SECURITY.md source).")
    ] = False,
) -> None:
    """Print every host (and path prefix) the tool may contact, why, and which flag uses it."""
    if as_json and markdown:
        raise typer.BadParameter("choose one of --json and --markdown")
    if as_json:
        sys.stdout.write(json.dumps(endpoint_rows(), indent=2) + "\n")
    elif markdown:
        sys.stdout.write(hosts_markdown())
    else:
        for row in endpoint_rows():
            for path in row["paths"]:
                typer.echo(f"https://{row['host']}{path if row['path_restricted'] else ''}")
            typer.echo(f"    purpose:    {row['purpose']}")
            typer.echo(f"    enabled by: {row['enabled_by']}")
        typer.echo(PER_COMMAND)
