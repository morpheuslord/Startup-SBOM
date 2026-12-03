"""``startup-sbom net hosts`` and the SECURITY.md host list generated from it."""

from __future__ import annotations

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from startup_sbom.cli import app
from startup_sbom.net import ENDPOINTS, url_allowed
from startup_sbom.netcli import endpoint_rows, hosts_markdown

runner = CliRunner()
SECURITY_MD = Path(__file__).resolve().parents[1] / "SECURITY.md"
BLOCK = re.compile(
    r"<!-- BEGIN net-hosts[^\n]*-->\n(?P<body>.*?)[ ]*<!-- END net-hosts -->", re.DOTALL
)


def test_security_md_host_list_matches_net_py() -> None:
    match = BLOCK.search(SECURITY_MD.read_text("utf-8"))
    assert match is not None, "SECURITY.md lost its generated net-hosts block"
    assert match.group("body") == hosts_markdown("   "), (
        "SECURITY.md is out of date: paste `startup-sbom net hosts --markdown` "
        "(indented three spaces) between the net-hosts markers"
    )


def test_json_output_covers_every_endpoint() -> None:
    result = runner.invoke(app, ["net", "hosts", "--json"])
    assert result.exit_code == 0
    rows = json.loads(result.output)
    assert rows == endpoint_rows()
    assert len(rows) == len(ENDPOINTS)
    for row in rows:
        assert row["port"] == 443
        assert set(row) == {"host", "port", "paths", "path_restricted", "purpose", "enabled_by"}
        for path in row["paths"]:
            assert url_allowed(f"https://{row['host']}{path}")


def test_plain_output_names_every_host_and_purpose() -> None:
    result = runner.invoke(app, ["net", "hosts"])
    assert result.exit_code == 0
    for e in ENDPOINTS:
        assert f"https://{e.host}" in result.output
        assert e.purpose in result.output
    assert "https://gitlab.com/exploit-database/" in result.output  # paths are shown


def test_markdown_output_is_the_table() -> None:
    result = runner.invoke(app, ["net", "hosts", "--markdown"])
    assert result.exit_code == 0
    assert result.output == hosts_markdown()
    assert result.output.count("\n") == len(ENDPOINTS) + 2


def test_conflicting_flags() -> None:
    result = runner.invoke(app, ["net", "hosts", "--json", "--markdown"])
    assert result.exit_code == 2


def test_markdown_indent_applies_to_every_line() -> None:
    lines = hosts_markdown("   ").splitlines()
    assert all(line.startswith("   |") for line in lines)
