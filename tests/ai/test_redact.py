"""``--ai-redact``: nothing masked leaves the process, answers come back unmasked."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import pytest
from canned import good_assessment, good_triage
from pydantic_ai import ModelResponse, ToolCallPart
from pydantic_ai.messages import ModelMessage, ModelRequest, ToolReturnPart, UserPromptPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from startup_sbom.ai.index import ReportIndex
from startup_sbom.ai.live import LiveAnalyst
from startup_sbom.ai.orchestrator import ModelSet, analyze_async
from startup_sbom.ai.redact import RedactMode, Redactor
from startup_sbom.ai.registry import AgentRegistry, builtin_specs
from startup_sbom.models import AIAssessment, GroundingResult, Package, PackageType, Report

TOKEN = re.compile(r"\b(?:path|pkg)#[0-9a-f]{10}\b")


def _pkg(name: str, version: str = "1.0", **kw: Any) -> Package:
    purl = kw.pop("purl", f"pkg:deb/debian/{name}@{version}")
    return Package(id=purl, purl=purl, type=PackageType.DEB, name=name, version=version, **kw)


# --------------------------------------------------------------------------- unit
def test_paths_masked_urls_kept() -> None:
    r = Redactor("paths")
    text = (
        "sshd at /usr/sbin/sshd loads /usr/lib/x86_64-linux-gnu/libssl.so.3; "
        "see https://security-tracker.debian.org/tracker/CVE-2024-6387 and "
        "unit systemd:/lib/systemd/system/ssh.service. N/A, 1/2, and/or, ./rel/path, ~/x"
    )
    masked = r.text(text)
    for leaked in ("/usr/sbin/sshd", "libssl.so.3", "/lib/systemd/system/ssh.service"):
        assert leaked not in masked
    assert "https://security-tracker.debian.org/tracker/CVE-2024-6387" in masked
    assert "N/A, 1/2, and/or" in masked
    assert r.restore(masked) == text


def test_packages_masked_with_word_boundaries() -> None:
    pkgs = [
        _pkg(
            "openssl", source_name="openssl", cpes=["cpe:2.3:a:openssl:openssl:3.0:*:*:*:*:*:*:*"]
        ),
        _pkg("libssl3", source_name="openssl"),
        _pkg("libstdc++6"),
        _pkg("g++"),
        _pkg("c"),
    ]
    r = Redactor("packages", pkgs)
    text = (
        "openssl (pkg:deb/debian/openssl@1.0) ships libssl3. libssl3-dev is not installed; "
        "nor is openssl-legacy. g++ and libstdc++6 are; so is c. cpe:2.3:a:openssl:openssl:3.0:"
        "*:*:*:*:*:*:* matched. abc stays, version 1.0 stays, CVE-2024-6119 stays."
    )
    masked = r.text(text)
    for leaked in ("openssl (", "pkg:deb/", " libssl3.", "g++ and", "libstdc++6 are", "so is c."):
        assert leaked not in masked
    for kept in ("libssl3-dev", "openssl-legacy", "abc stays", "1.0 stays", "CVE-2024-6119"):
        assert kept in masked
    assert r.restore(masked) == text


def test_all_mode_keeps_tokens_intact_inside_paths() -> None:
    r = Redactor("all", [_pkg("requests")])
    text = "/usr/lib/python3/dist-packages/requests/api.py imports requests"
    masked = r.text(text)
    assert "requests" not in masked
    assert "/usr/lib" not in masked
    assert len(TOKEN.findall(masked)) == 2
    assert r.restore(masked) == text


def test_tokens_are_stable_per_run_and_keyed() -> None:
    a, b = Redactor("paths"), Redactor("paths")
    assert a.text("/etc/shadow") == a.text("/etc/shadow")
    # a fresh key per run: a provider cannot precompute the token of a guessed value
    assert a.text("/etc/shadow") != b.text("/etc/shadow")
    assert hashlib_free(a.text("/etc/shadow"))


def hashlib_free(token: str) -> bool:
    import hashlib

    return hashlib.sha256(b"/etc/shadow").hexdigest()[:10] not in token


def test_data_walks_nested_structures() -> None:
    r = Redactor("all", [_pkg("bash")])
    data = {"/etc/passwd": ["bash", {"x": "/bin/bash"}], "n": 3, "f": 1.5, "b": True, "z": None}
    masked = r.data(data)
    blob = json.dumps(masked)
    assert "bash" not in blob
    assert "/etc/passwd" not in blob
    assert masked["n"] == 3
    assert masked["b"] is True
    assert masked["z"] is None
    assert r.restore_data(masked) == data


def test_restore_leaves_unknown_tokens_alone() -> None:
    r = Redactor("paths")
    assert r.restore("pkg#0123456789 and path#abcdefabcd") == "pkg#0123456789 and path#abcdefabcd"


@pytest.mark.parametrize("bad", ["", "nope", "PATHS"])
def test_bad_mode(bad: str) -> None:
    with pytest.raises(ValueError, match=r"RedactMode|not a valid"):
        Redactor(bad)


def test_paths_mode_ignores_packages() -> None:
    r = Redactor(RedactMode.paths, [_pkg("bash")])
    assert r.text("bash") == "bash"
    assert r.masks_paths
    assert not r.masks_packages


def test_empty_and_hostile_text() -> None:
    r = Redactor("all", [_pkg("x(y")])
    assert r.text("") == ""
    hostile = "x(y " + "/a" * 5000 + " \x00 " + chr(0x202E) + " /etc/../../root"
    assert r.restore(r.text(hostile)) == hostile


def test_many_packages_stay_fast() -> None:
    pkgs = [_pkg(f"lib{i}-thing", f"{i}.0") for i in range(3000)]
    r = Redactor("packages", pkgs)
    text = (" ".join(f"lib{i}-thing" for i in range(0, 3000, 7)) + " ") * 3
    started = time.monotonic()
    masked = r.text(text)
    assert time.monotonic() - started < 5
    assert "-thing" not in masked


def test_restore_model_round_trips(report: Report) -> None:
    r = Redactor("all", report.packages)
    assessment = AIAssessment(
        provider="p",
        model="m",
        generated=datetime.now(UTC),
        input_sha256="0" * 64,
        grounding=GroundingResult(passed=True, grounded_ratio=1.0),
        executive_summary=r.text("upgrade openssh-server in /usr/sbin"),
    )
    restored = r.restore_model(assessment)
    assert restored.executive_summary == "upgrade openssh-server in /usr/sbin"


# --------------------------------------------------------------------------- index
def test_index_masks_outbound_and_resolves_inbound(report: Report) -> None:
    r = Redactor("all", report.packages)
    index = ReportIndex(report, redactor=r)
    pkg = report.packages[0]
    payload = json.dumps(index.outbound(index.lookup_package(pkg.id)))
    assert pkg.name not in payload
    assert pkg.id not in payload
    token = r.text(pkg.id)
    assert index.resolve("package", token) == pkg.id
    assert index.known(token)
    found = index.lookup_package(r.text(pkg.name))
    assert found["total"] >= 1


def test_index_without_redactor_is_unchanged(report: Report) -> None:
    index = ReportIndex(report)
    assert index.outbound({"a": "/etc/passwd"}) == {"a": "/etc/passwd"}
    assert index.inbound("pkg#0123456789") == "pkg#0123456789"


# --------------------------------------------------------------------------- end to end
def _outgoing(messages: list[ModelMessage]) -> list[str]:
    """Everything this process put into requests (prompts and tool results)."""
    return [
        str(part.content)
        for m in messages
        if isinstance(m, ModelRequest)
        for part in m.parts
        if isinstance(part, ToolReturnPart | UserPromptPart)
    ]


def _secrets(report: Report) -> set[str]:
    names = {p.name for p in report.packages} | {p.id for p in report.packages}
    paths = {b.path for b in report.binaries}
    return {s for s in names | paths if len(s) > 3}


def test_analyze_never_sends_masked_values(report: Report) -> None:
    sent: list[str] = []

    def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        sent.extend(_outgoing(messages))
        step = len([m for m in messages if m.kind == "response"])
        tools = [t.name for t in info.function_tools]
        output_tool = info.output_tools[0].name
        if any(n.startswith("ask_") for n in tools):
            script = [
                ToolCallPart("get_summary", {}),
                ToolCallPart("list_threats", {}),
                ToolCallPart("get_threat", {"threat_id": "TH-0001"}),
                ToolCallPart("ask_triage", {"task": "rank the threats"}),
            ]
            if step < len(script):
                return ModelResponse(parts=[script[step]])
            # cite a masked package token, as a real model would after redaction
            final = good_assessment()
            token = next(t for s in sent for t in TOKEN.findall(s) if t.startswith("pkg#"))
            final["caveats"] = [f"verify {token} on the host"]
            return ModelResponse(parts=[ToolCallPart(output_tool, final)])
        return ModelResponse(parts=[ToolCallPart(output_tool, good_triage())])

    assessment = asyncio.run(
        analyze_async(
            report,
            models=ModelSet.single(FunctionModel(fn)),
            registry=AgentRegistry(builtin_specs()),
            agents=["triage"],
            max_cost_usd=None,
            web_search=False,
            redact="all",
        )
    )
    blob = "\n".join(sent)
    assert TOKEN.search(blob)
    for secret in _secrets(report):
        assert secret not in blob, secret
    # the stored assessment reads normally again
    assert not TOKEN.search(assessment.model_dump_json())
    restored = assessment.caveats[0].removeprefix("verify ").removesuffix(" on the host")
    assert restored in {v for p in report.packages for v in (p.name, p.id, p.source_name) if v}
    assert assessment.grounding.passed


def test_analyze_without_redaction_sends_real_values(report: Report) -> None:
    sent: list[str] = []

    def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        sent.extend(_outgoing(messages))
        step = len([m for m in messages if m.kind == "response"])
        output_tool = info.output_tools[0].name
        if step == 0:
            return ModelResponse(parts=[ToolCallPart("list_threats", {})])
        return ModelResponse(parts=[ToolCallPart(output_tool, good_assessment())])

    asyncio.run(
        analyze_async(
            report,
            models=ModelSet.single(FunctionModel(fn)),
            registry=AgentRegistry(builtin_specs()),
            agents=["triage"],
            max_cost_usd=None,
            web_search=False,
        )
    )
    assert not TOKEN.search("\n".join(sent))


# --------------------------------------------------------------------------- live analyst
PROMPTS: list[str] = []


async def _echo(messages: list[ModelMessage], info: AgentInfo) -> AsyncIterator[str]:
    last = str(messages[-1])
    PROMPTS.append(last)
    token = TOKEN.search(last)
    yield f"watch {token.group(0)}" if token else "nothing"


def _live(redact: str, digest: str, data: dict[str, Any]) -> LiveAnalyst:
    PROMPTS.clear()
    analyst = LiveAnalyst(
        lambda e: None, model_override=FunctionModel(stream_function=_echo), redact=redact
    )
    with analyst:
        analyst.observe("Binaries", digest, ops=["open /usr/sbin/sshd"], data=data)
    return analyst


def test_live_paths_masked_and_commentary_restored() -> None:
    analyst = _live(
        "paths", "sshd is /usr/sbin/sshd, setuid /usr/bin/sudo", {"top": "/usr/bin/sudo"}
    )
    prompt = "\n".join(PROMPTS)
    assert "/usr/sbin/sshd" not in prompt
    assert "/usr/bin/sudo" not in prompt
    assert analyst.commentary
    _stage, text = analyst.commentary[0]
    assert text.startswith("watch /usr/")


def test_live_packages_sends_titles_and_numbers_only() -> None:
    _live("packages", "openssh-server 1:9.2 is vulnerable", {"packages": 120, "worst": "openssh"})
    prompt = "\n".join(PROMPTS)
    assert "openssh" not in prompt
    assert "/usr/sbin/sshd" not in prompt
    assert "120" in prompt
    assert "Binaries" in prompt


# --------------------------------------------------------------------------- CLI wiring
def test_scan_ai_redact_reaches_the_assessment(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    import startup_sbom.ai as ai_pkg
    from startup_sbom import cli

    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    seen: dict[str, object] = {}

    def fake_analyze(report: Report, **kw: object) -> AIAssessment:
        seen.update(kw)
        raise ai_pkg.AIConfigError("stop here")

    monkeypatch.setattr(ai_pkg, "analyze", fake_analyze, raising=False)
    base = ["--sources", "none", "--no-eol", "--no-epss", "--no-kev", "--no-live", "-q"]
    result = CliRunner().invoke(
        cli.app, ["scan", f"dir:{root}", *base, "--ai", "--ai-redact", "packages"]
    )
    assert result.exit_code == 0, result.output
    assert seen["redact"] is RedactMode.packages
    bad = CliRunner().invoke(cli.app, ["scan", f"dir:{root}", *base, "--ai-redact", "names"])
    assert bad.exit_code == 2


def test_ai_analyze_redact_option(
    tmp_path: Any, report: Report, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    import startup_sbom.ai.orchestrator as orch
    from startup_sbom.ai import cli as ai_cli

    path = tmp_path / "report.json"
    path.write_text(report.model_dump_json())
    seen: dict[str, object] = {}

    def fake(rep: Report, **kw: object) -> AIAssessment:
        seen.update(kw)
        raise orch.AIConfigError("stop here")

    monkeypatch.setattr(orch, "analyze", fake)
    result = CliRunner().invoke(ai_cli.app, ["analyze", str(path), "--redact", "all", "-q"])
    assert result.exit_code == 2
    assert seen["redact"] is RedactMode.all
