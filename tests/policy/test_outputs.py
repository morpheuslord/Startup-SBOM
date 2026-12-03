"""Policy results in every output: JSON, SARIF suppressions, Markdown, HTML, console, VEX."""

from __future__ import annotations

import io
import json
from datetime import timedelta
from typing import Any

import pytest
from policydata import CHAIN_SSHD, EOL_ID, SSHD_6387, TODAY
from reportdata import HOSTILE, validate_schema
from rich.console import Console

from startup_sbom.models import Report
from startup_sbom.policy.documents import ExceptionsDocument, PolicyDocument
from startup_sbom.policy.engine import PolicyEngine
from startup_sbom.report import FORMATS, json_schema, print_console, render, render_bytes

POLICY = """\
version: 1
rules:
  - id: no-kev-reachable-root
    description: KEV flaw on a path to root
    when: { kev: true, reachable: true, chain_reaches: [root] }
    action: fail
  - id: eol-distro
    when: { finding_kind: eol }
    action: warn
"""


def exceptions_text(reason: str = "Bastion only", expires: str = "2027-03-31") -> str:
    return f"""\
version: 1
exceptions:
  - match: {{ vuln: CVE-2024-6387, purl: "pkg:deb/debian/openssh-server" }}
    reason: {json.dumps(reason)}
    owner: platform-team
    ticket: SEC-1234
    approved_by: ciso-delegate
    expires: {expires}
  - match: {{ id: {EOL_ID} }}
    reason: Upgrade planned for Q1
    owner: platform-team
    approved_by: ciso-delegate
    expires: {(TODAY - timedelta(days=1)).isoformat()}
  - match: {{ vuln: CVE-1999-0001 }}
    reason: Stale entry
    owner: someone
    approved_by: someone-else
    expires: 2030-01-01
"""


@pytest.fixture
def evaluated(report: Report) -> Report:
    PolicyEngine(
        PolicyDocument.from_text(POLICY),
        ExceptionsDocument.from_text(exceptions_text()),
        today=TODAY,
    ).apply(report)
    return report


def test_policy_result_shape(evaluated: Report) -> None:
    p = evaluated.policy
    assert p is not None
    assert p.verdict == "fail"
    assert [a.finding for a in p.accepted] == [SSHD_6387]
    assert len(p.expired) == 1
    assert p.expired[0].match.id == EOL_ID
    assert len(p.unused) == 1
    assert p.unused[0].match.vuln == "CVE-1999-0001"
    assert p.evaluated_on == TODAY
    assert p.rules[0].matched == [SSHD_6387, CHAIN_SSHD]
    assert p.rules[1].matched == [EOL_ID]
    assert p.rules[1].accepted == []


def test_native_json_round_trips_and_schema_lists_policy(evaluated: Report) -> None:
    doc = json.loads(render(evaluated, "json"))
    assert doc["metadata"]["schema_version"] == "2.3"
    assert doc["policy"]["verdict"] == "fail"
    assert doc["policy"]["accepted"][0]["exception"]["expires"] == "2027-03-31"
    assert Report.model_validate(doc).policy == evaluated.policy
    schema = json.loads(json_schema())
    assert "policy" in schema["properties"]
    assert {"PolicyResult", "AcceptedRisk", "RiskException", "ExceptionMatch"} <= set(
        schema["$defs"]
    )


def test_reports_without_policy_still_render_null(report: Report) -> None:
    assert json.loads(render(report, "json"))["policy"] is None
    assert "## Policy" not in render(report, "markdown")
    assert 'id="policy"' not in render(report, "html")
    sarif = json.loads(render(report, "sarif"))
    run = sarif["runs"][0]
    assert "policy" not in run["properties"]
    assert not any("suppressions" in r for r in run["results"])


# --------------------------------------------------------------------- SARIF
def _results(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return list(doc["runs"][0]["results"])


def test_sarif_suppressions_with_justification(evaluated: Report) -> None:
    doc = json.loads(render(evaluated, "sarif"))
    validate_schema(doc, "sarif-2.1.0.schema.json")
    suppressed = [r for r in _results(doc) if "suppressions" in r]
    assert suppressed, "the accepted CVE must be suppressed"
    assert {r["ruleId"] for r in suppressed} == {"CVE-2024-6387"}
    sup = suppressed[0]["suppressions"]
    assert sup == [
        {
            "kind": "external",
            "status": "accepted",
            "justification": "Bastion only",
            "properties": {
                "owner": "platform-team",
                "approvedBy": "ciso-delegate",
                "ticket": "SEC-1234",
                "expires": "2027-03-31",
                "match": {"vuln": "CVE-2024-6387", "purl": "pkg:deb/debian/openssh-server"},
            },
        }
    ]
    assert suppressed[0]["properties"]["findingId"] == SSHD_6387
    assert suppressed[0]["properties"]["policyRules"] == ["no-kev-reachable-root"]
    chain = next(r for r in _results(doc) if r["properties"].get("chainId") == CHAIN_SSHD)
    assert "suppressions" not in chain  # accepting a CVE does not accept the chain
    assert chain["properties"]["policyRules"] == ["no-kev-reachable-root"]
    eol = [r for r in _results(doc) if r["properties"].get("findingId") == EOL_ID]
    assert eol
    assert "suppressions" not in eol[0]
    assert eol[0]["properties"]["policyRules"] == ["eol-distro"]


def test_sarif_run_properties_and_notifications(evaluated: Report) -> None:
    run = json.loads(render(evaluated, "sarif"))["runs"][0]
    pol = run["properties"]["policy"]
    assert pol["verdict"] == "fail"
    assert pol["accepted"] == 1
    assert pol["expired"] == 1
    assert pol["rules"][0] == {"id": "no-kev-reachable-root", "action": "fail", "matched": 2}
    notes = run["invocations"][0]["toolExecutionNotifications"]
    texts = [n["message"]["text"] for n in notes if n["message"]["text"].startswith("Policy:")]
    assert any("expired on" in t for t in texts)
    assert all(n["level"] == "error" for n in notes if n["message"]["text"].startswith("Policy:"))


def test_sarif_with_hostile_reason_validates(report: Report) -> None:
    PolicyEngine(
        None, ExceptionsDocument.from_text(exceptions_text(reason=HOSTILE)), today=TODAY
    ).apply(report)
    doc = json.loads(render(report, "sarif"))
    validate_schema(doc, "sarif-2.1.0.schema.json")
    sup = next(r for r in _results(doc) if "suppressions" in r)["suppressions"][0]
    assert sup["justification"].startswith("evil</script>")  # JSON-escaped, not rendered


# --------------------------------------------------------------------- VEX stays conservative
def test_vex_never_turns_accepted_risk_into_not_affected(report: Report) -> None:
    vex_formats = [f for f in ("openvex", "cdx-vex", "csaf-vex") if f in FORMATS]
    before = {f: render(report, f) for f in vex_formats}
    PolicyEngine(None, ExceptionsDocument.from_text(exceptions_text()), today=TODAY).apply(report)
    assert {f: render(report, f) for f in vex_formats} == before
    statements = {
        s["vulnerability"]["name"]: s for s in json.loads(render(report, "openvex"))["statements"]
    }
    assert statements["CVE-2024-6387"]["status"] == "affected"


# --------------------------------------------------------------------- human formats
def test_markdown_policy_section(evaluated: Report) -> None:
    text = render(evaluated, "markdown")
    assert "## Policy" in text
    assert "Verdict: **FAIL**" in text
    assert "### Accepted risk" in text
    assert "### Expired exceptions" in text
    assert "### Unused exceptions" in text
    assert "Policy verdict: **FAIL**; 1 finding(s) under accepted risk" in text
    assert "affected (accepted risk)" in text  # vulnerability table row
    assert "| no-kev-reachable-root | fail | 2 | 1 | KEV flaw on a path to root |" in text
    assert text.index("## Policy") < text.index("## Top threats")


def test_html_policy_section(evaluated: Report) -> None:
    text = render(evaluated, "html")
    assert '<section id="policy"><h2>Policy <span class="badge eol-yes">FAIL</span>' in text
    assert '<a href="#policy">Policy</a>' in text
    assert "<h3>Accepted risk</h3>" in text
    assert "<h3>Expired exceptions</h3>" in text
    assert "accepted risk</span>" in text


def test_human_formats_escape_hostile_exception_text(report: Report) -> None:
    PolicyEngine(
        PolicyDocument.from_text(POLICY),
        ExceptionsDocument.from_text(exceptions_text(reason=HOSTILE)),
        today=TODAY,
    ).apply(report)
    html = render(report, "html")
    assert "<script>alert(1)</script>" not in html
    assert "evil&lt;/script&gt;" in html
    md = render(report, "markdown")
    assert "<script>" not in md
    out = io.StringIO()
    print_console(report, Console(file=out, width=160, color_system=None))
    console = out.getvalue()
    assert "Policy" in console
    assert "Verdict: FAIL" in console
    assert "expired on" in console


@pytest.mark.parametrize(
    "fmt", sorted(f for f in FORMATS if f != "pdf" and not FORMATS[f].directory)
)
def test_every_format_renders_with_a_policy(evaluated: Report, fmt: str) -> None:
    assert render_bytes(evaluated, fmt)
