"""Policy rule evaluation, exceptions, expiry and the shared CI gate."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
import yaml
from policydata import (
    CHAIN_NGINX_SUDO,
    CHAIN_SSHD,
    EOL_ID,
    LIBC_0001,
    LIBC_0002,
    LZMA_3094,
    SC_THIRD_PARTY,
    SC_UNMANAGED,
    SSHD_6387,
    SUDO_7777,
    TODAY,
)
from reportdata import SSHD

from startup_sbom.cli import policy_violated
from startup_sbom.models import Report, VulnStatus
from startup_sbom.policy.documents import ExceptionsDocument, PolicyDocument
from startup_sbom.policy.engine import PolicyEngine
from startup_sbom.policy.findings import FindingIndex, FindingKind
from startup_sbom.policy.gate import Gate


def policy(*rules: dict[str, Any]) -> PolicyDocument:
    return PolicyDocument.from_text(yaml.safe_dump({"version": 1, "rules": list(rules)}))


def exceptions(*items: dict[str, Any]) -> ExceptionsDocument:
    return ExceptionsDocument.from_text(yaml.safe_dump({"version": 1, "exceptions": list(items)}))


def exc(match: dict[str, str], *, expires: Any = None, **kw: str) -> dict[str, Any]:
    return {
        "match": match,
        "reason": kw.get("reason", "compensating control"),
        "owner": "platform-team",
        "approved_by": "ciso-delegate",
        "expires": TODAY + timedelta(days=30) if expires is None else expires,
        **({"ticket": kw["ticket"]} if "ticket" in kw else {}),
    }


def matched(report: Report, when: dict[str, Any]) -> set[str]:
    doc = policy({"id": "r", "when": when, "action": "fail"})
    result = PolicyEngine(doc, today=TODAY).evaluate(report)
    return set(result.rules[0].matched)


# --------------------------------------------------------------------- findings
def test_findings_cover_active_vulns_chains_and_supply_chain(report: Report) -> None:
    index = FindingIndex(report)
    kinds = {f.id: f.kind for f in index}
    assert kinds == {
        SSHD_6387: FindingKind.VULNERABILITY,
        LZMA_3094: FindingKind.VULNERABILITY,
        LIBC_0001: FindingKind.VULNERABILITY,
        LIBC_0002: FindingKind.VULNERABILITY,
        SUDO_7777: FindingKind.VULNERABILITY,
        CHAIN_NGINX_SUDO: FindingKind.CHAIN,
        CHAIN_SSHD: FindingKind.CHAIN,
        SC_THIRD_PARTY: FindingKind.SUPPLY_CHAIN,
        SC_UNMANAGED: FindingKind.SUPPLY_CHAIN,
        EOL_ID: FindingKind.EOL,
    }  # CVE-2022-9999 is not_affected: never a finding
    assert index.get("nope") is None
    assert index.get(SSHD_6387) is not None


# --------------------------------------------------------------------- rule table
RULE_TABLE: list[tuple[dict[str, Any], set[str]]] = [
    ({"kev": True}, {SSHD_6387, LIBC_0002, CHAIN_SSHD}),
    ({"kev": False}, {LZMA_3094, LIBC_0001, SUDO_7777, CHAIN_NGINX_SUDO}),
    ({"kev": True, "reachable": True}, {SSHD_6387, CHAIN_SSHD}),
    (
        {"kev": True, "reachable": True, "chain_reaches": ["root", "container-escape"]},
        {SSHD_6387, CHAIN_SSHD},
    ),
    ({"chain_reaches": "container_escape"}, set()),
    ({"chain_reaches": ["ROOT"]}, {SSHD_6387, SUDO_7777, CHAIN_SSHD, CHAIN_NGINX_SUDO}),
    ({"epss_gte": 0.5}, {LZMA_3094}),
    ({"epss_gte": 0.43}, {SSHD_6387, LZMA_3094, CHAIN_SSHD}),
    ({"epss_gte": 0.5, "network_exposed": True}, set()),
    ({"epss_gte": 0.4, "network_exposed": True}, {SSHD_6387, CHAIN_SSHD}),
    ({"network_exposed": False}, {LZMA_3094, LIBC_0001, LIBC_0002, SUDO_7777}),
    ({"finding_kind": "eol"}, {EOL_ID}),
    ({"finding_kind": ["chain"], "network_exposed": True}, {CHAIN_SSHD, CHAIN_NGINX_SUDO}),
    ({"severity": "critical"}, {LZMA_3094, CHAIN_SSHD}),
    ({"severity": ["Medium", "low"]}, {LIBC_0001, LIBC_0002, SC_THIRD_PARTY, EOL_ID}),
    (
        {"severity_gte": "high"},
        {SSHD_6387, LZMA_3094, SUDO_7777, CHAIN_NGINX_SUDO, CHAIN_SSHD, SC_UNMANAGED},
    ),
    ({"severity_gte": "critical", "finding_kind": "vulnerability"}, {LZMA_3094}),
    ({"ssvc": "act"}, {SSHD_6387, CHAIN_SSHD}),
    ({"ssvc": ["Track*"]}, {SUDO_7777}),
    ({"reachability": "setuid"}, {SUDO_7777}),
    ({"reachability": ["network-service", "linked_by_service"]}, {SSHD_6387, LZMA_3094}),
    ({"fix_available": False, "severity_gte": "medium"}, {LZMA_3094, LIBC_0001, SUDO_7777}),
    ({"fix_available": True}, {SSHD_6387}),
    ({"purl": "pkg:deb/debian/openssh-server"}, {SSHD_6387, CHAIN_SSHD}),
    ({"purl": "pkg:deb/debian/openssh-server@1:9.2p1-2+deb12u3"}, {SSHD_6387, CHAIN_SSHD}),
    ({"purl": "pkg:deb/debian/openssh-server@9.9"}, set()),
    ({"purl": "pkg:deb/debian/libc6?arch=i386"}, {LIBC_0001, LIBC_0002}),
    ({"purl": "pkg:deb/debian/libc6?arch=arm64"}, set()),
    ({"purl": "pkg:deb/debian/liblzma5", "finding_kind": "supply_chain"}, {SC_THIRD_PARTY}),
    ({"vuln": "debian-cve-2024-6387"}, {SSHD_6387}),  # alias, case-insensitive
    ({"vuln": "CVE-2023-7777"}, {SUDO_7777, CHAIN_NGINX_SUDO}),
    ({"package": "sudo"}, {SUDO_7777, CHAIN_NGINX_SUDO}),
    ({"package": ["libc6", "nope"]}, {LIBC_0001, LIBC_0002}),
    ({"supply_chain_kind": "third_party_repo"}, {SC_THIRD_PARTY}),
    ({"supply_chain_kind": "eol_distro"}, {EOL_ID}),
    ({"mitigated": True}, set()),
    ({"mitigated": False}, {CHAIN_NGINX_SUDO, CHAIN_SSHD}),
    ({"risk_gte": 80}, {SSHD_6387, LZMA_3094, CHAIN_SSHD}),
    ({"risk_gte": 0}, {SSHD_6387, LZMA_3094, LIBC_0001, SUDO_7777, CHAIN_NGINX_SUDO, CHAIN_SSHD}),
    ({"id": CHAIN_NGINX_SUDO}, {CHAIN_NGINX_SUDO}),
    ({"id": [SSHD_6387, EOL_ID, "no-such-id"]}, {SSHD_6387, EOL_ID}),
    ({"kev": True, "finding_kind": "supply_chain"}, set()),  # field does not apply
]


@pytest.mark.parametrize(("when", "expected"), RULE_TABLE, ids=[str(w) for w, _ in RULE_TABLE])
def test_rule_evaluation_table(report: Report, when: dict[str, Any], expected: set[str]) -> None:
    assert matched(report, when) == expected


def test_rule_evaluation_on_an_empty_report() -> None:
    from reportdata import build_report

    r = build_report()
    r.vulnerabilities, r.threats, r.attack_chains = [], [], []
    r.supply_chain.findings = []
    result = PolicyEngine(policy({"id": "r", "when": {"kev": True}, "action": "fail"})).evaluate(r)
    assert result.verdict == "pass"
    assert result.rules[0].matched == []


def test_fixed_and_not_affected_vulns_never_match(report: Report) -> None:
    for v in report.vulnerabilities:
        v.status = VulnStatus.FIXED
    assert matched(report, {"kev": True}) == {CHAIN_SSHD}


def test_evaluate_does_not_change_the_report(report: Report) -> None:
    before = report.model_dump_json()
    PolicyEngine(policy({"id": "r", "when": {"kev": True}, "action": "fail"})).evaluate(report)
    assert report.model_dump_json() == before


# --------------------------------------------------------------------- verdicts
def test_verdict_fail_warn_info_and_pass(report: Report) -> None:
    doc = policy(
        {"id": "kev", "when": {"kev": True, "reachable": True}, "action": "fail"},
        {"id": "eol", "when": {"finding_kind": "eol"}, "action": "warn"},
        {"id": "big", "when": {"risk_gte": 0}, "action": "info"},
        {"id": "never", "when": {"chain_reaches": "host"}, "action": "fail"},
    )
    result = PolicyEngine(doc, today=TODAY).apply(report)
    assert report.policy is result
    assert result.verdict == "fail"
    assert [r.id for r in result.rules] == ["kev", "eol", "big", "never"]
    assert any(x.startswith("rule kev (fail) matched 2 finding(s)") for x in result.reasons)
    assert any(x.startswith("rule eol (warn)") for x in result.reasons)
    assert not any("big" in x or "never" in x for x in result.reasons)
    assert result.reasons[0].startswith("rule kev")  # failures first

    warn_only = PolicyEngine(
        policy({"id": "eol", "when": {"finding_kind": "eol"}, "action": "warn"})
    )
    assert warn_only.evaluate(report).verdict == "warn"
    info_only = PolicyEngine(policy({"id": "i", "when": {"risk_gte": 0}, "action": "info"}))
    assert info_only.evaluate(report).verdict == "pass"


def test_reason_lists_at_most_five_ids(report: Report) -> None:
    doc = policy({"id": "all", "when": {"severity_gte": "unknown"}, "action": "fail"})
    reason = PolicyEngine(doc).evaluate(report).reasons[0]
    assert "matched 10 finding(s)" in reason
    assert reason.endswith("and 5 more")


# --------------------------------------------------------------------- exceptions
def test_exception_accepts_a_vulnerability_and_keeps_it_reported(report: Report) -> None:
    excs = exceptions(
        exc({"vuln": "CVE-2024-6387", "purl": "pkg:deb/debian/openssh-server"}, ticket="SEC-1")
    )
    doc = policy({"id": "kev", "when": {"kev": True, "reachable": True}, "action": "fail"})
    result = PolicyEngine(doc, excs, today=TODAY).apply(report)
    assert [a.finding for a in result.accepted] == [SSHD_6387]
    acc = result.accepted[0]
    assert (acc.kind, acc.vulnerability, acc.package) == ("vulnerability", "CVE-2024-6387", SSHD)
    assert acc.exception.ticket == "SEC-1"
    assert result.rules[0].matched == [SSHD_6387, CHAIN_SSHD]  # still listed as matched
    assert result.rules[0].accepted == [SSHD_6387]
    assert result.verdict == "fail"  # the chain is not covered by a vuln exception
    assert any(v.id == "CVE-2024-6387" for v in report.vulnerabilities)  # nothing removed
    assert any(t.vulnerability == "CVE-2024-6387" for t in report.threats)


def test_chain_is_only_accepted_by_its_own_id(report: Report) -> None:
    by_purl = exceptions(exc({"purl": "pkg:deb/debian/openssh-server"}))
    result = PolicyEngine(None, by_purl, today=TODAY).evaluate(report)
    assert {a.finding for a in result.accepted} == {SSHD_6387}
    by_vuln_and_id = exceptions(exc({"vuln": "CVE-2024-6387", "id": CHAIN_SSHD}))
    result = PolicyEngine(None, by_vuln_and_id, today=TODAY).evaluate(report)
    assert result.accepted == []  # a chain is not a vulnerability finding
    assert len(result.unused) == 1
    by_id = exceptions(exc({"id": CHAIN_SSHD}))
    result = PolicyEngine(None, by_id, today=TODAY).evaluate(report)
    assert [(a.finding, a.kind) for a in result.accepted] == [(CHAIN_SSHD, "chain")]


def test_exception_on_supply_chain_finding_by_id_and_purl(report: Report) -> None:
    excs = exceptions(exc({"id": EOL_ID}), exc({"purl": "pkg:deb/debian/liblzma5"}))
    result = PolicyEngine(None, excs, today=TODAY).evaluate(report)
    assert {a.finding for a in result.accepted} == {EOL_ID, SC_THIRD_PARTY, LZMA_3094}
    assert result.unused == []
    assert result.verdict == "pass"


def test_all_keys_of_a_match_must_hold(report: Report) -> None:
    excs = exceptions(exc({"vuln": "CVE-2024-6387", "purl": "pkg:deb/debian/nginx"}))
    result = PolicyEngine(None, excs, today=TODAY).evaluate(report)
    assert result.accepted == []
    assert result.verdict == "warn"
    assert "matches no finding" in result.reasons[0]


def test_first_matching_exception_wins_and_both_count_as_used(report: Report) -> None:
    excs = exceptions(
        exc({"vuln": "CVE-2024-6387"}, reason="first"),
        exc({"purl": "pkg:deb/debian/openssh-server"}, reason="second"),
    )
    result = PolicyEngine(None, excs, today=TODAY).evaluate(report)
    assert [a.exception.reason for a in result.accepted] == ["first"]
    assert result.unused == []


@pytest.mark.parametrize(
    ("delta", "expired"),
    [(-365, True), (-1, True), (0, False), (1, False), (3650, False)],
    ids=["last-year", "yesterday", "today", "tomorrow", "in-ten-years"],
)
def test_expiry(report: Report, delta: int, expired: bool) -> None:
    excs = exceptions(exc({"vuln": "CVE-2024-6387"}, expires=TODAY + timedelta(days=delta)))
    result = PolicyEngine(None, excs, today=TODAY).apply(report)
    assert (len(result.expired) == 1) is expired
    assert (result.verdict == "fail") is expired
    if expired:
        assert result.accepted == []  # not applied
        assert "expired on" in result.reasons[0]
        assert "owner platform-team" in result.reasons[0]
        assert Gate("none").violated(report)  # an expired exception alone fails the gate
        assert Gate("act").reached(report)  # and the finding counts again
    else:
        assert [a.finding for a in result.accepted] == [SSHD_6387]
        assert not Gate("act").reached(report)


def test_expired_exception_that_matches_nothing_still_fails(report: Report) -> None:
    excs = exceptions(exc({"vuln": "CVE-1999-0001"}, expires=TODAY - timedelta(days=1)))
    result = PolicyEngine(None, excs, today=TODAY).evaluate(report)
    assert result.verdict == "fail"
    assert result.unused == []  # expired ones are reported as expired, not unused


def test_engine_defaults_to_the_current_utc_day(report: Report) -> None:
    engine = PolicyEngine(None, exceptions(exc({"vuln": "CVE-2024-6387"}, expires="2000-01-01")))
    result = engine.evaluate(report)
    assert result.verdict == "fail"
    assert result.evaluated_on > TODAY - timedelta(days=3650)


def test_load_returns_none_without_files() -> None:
    assert PolicyEngine.load(None, None) is None


# --------------------------------------------------------------------- the gate
def test_gate_without_policy_matches_the_old_fail_on_behaviour(report: Report) -> None:
    assert report.policy is None
    for level, expected in [
        ("none", False),
        ("low", True),
        ("high", True),
        ("critical", True),
        ("attend", True),
        ("act", True),
    ]:
        assert policy_violated(report, level) is expected, level
    only_low = report.model_copy(deep=True)
    only_low.vulnerabilities = [v for v in only_low.vulnerabilities if v.id == "CVE-2023-0002"]
    only_low.threats = []
    assert policy_violated(only_low, "low")
    assert not policy_violated(only_low, "medium")
    assert not policy_violated(only_low, "act")


def test_gate_ignores_accepted_findings(report: Report) -> None:
    excs = exceptions(
        exc({"vuln": "CVE-2024-6387"}),  # the only Act threat
        exc({"vuln": "CVE-2024-3094"}),  # the only critical vulnerability and an Attend threat
    )
    PolicyEngine(None, excs, today=TODAY).apply(report)
    assert report.policy is not None
    assert report.policy.verdict == "pass"
    assert not policy_violated(report, "act")
    assert not policy_violated(report, "critical")
    assert policy_violated(report, "high")  # CVE-2023-7777 is still high
    assert not policy_violated(report, "attend")  # Track* is below Attend


def test_gate_fails_on_policy_verdict_even_with_fail_on_none(report: Report) -> None:
    doc = policy({"id": "eol", "when": {"finding_kind": "eol"}, "action": "fail"})
    PolicyEngine(doc, today=TODAY).apply(report)
    assert policy_violated(report, "none")
    accepted = exceptions(exc({"id": EOL_ID}))
    PolicyEngine(doc, accepted, today=TODAY).apply(report)
    assert not policy_violated(report, "none")


def test_gate_with_explicit_subsets(report: Report) -> None:
    gate = Gate("high")
    assert not gate.reached(report, vulnerabilities=[], threats=[])
    low = [v for v in report.vulnerabilities if v.id == "CVE-2023-0002"]
    assert not gate.reached(report, vulnerabilities=low)
    fixed = report.vulnerabilities[0].model_copy(update={"status": VulnStatus.FIXED})
    assert not gate.reached(report, vulnerabilities=[fixed])
    with pytest.raises(ValueError, match="'urgent' is not a valid FailOn"):
        Gate("urgent")


def test_vex_not_affected_never_gates_and_is_not_a_finding(report: Report) -> None:
    from startup_sbom.models import VexClaim, VexOrigin

    for v in report.vulnerabilities:
        if v.id == "CVE-2024-6387":  # the only Act threat; its threat is kept to be strict
            v.status_before_vex, v.status = v.status, VulnStatus.NOT_AFFECTED
            v.vex = [
                VexClaim(
                    origin=VexOrigin("vendor"),
                    author="Debian",
                    source="feed",
                    status=VulnStatus.NOT_AFFECTED,
                    product=SSHD,
                    applied=True,
                )
            ]
    assert SSHD_6387 not in {f.id for f in FindingIndex(report)}
    assert not policy_violated(report, "act")
    assert policy_violated(report, "attend")  # CVE-2024-3094 is still Attend


def test_accepting_a_vex_settled_match_is_an_unused_exception(report: Report) -> None:
    for v in report.vulnerabilities:
        if v.id == "CVE-2024-6387":
            v.status = VulnStatus.NOT_AFFECTED
    engine = PolicyEngine(None, exceptions(exc({"vuln": "CVE-2024-6387"})), today=TODAY)
    result = engine.evaluate(report)
    assert result.accepted == []
    assert len(result.unused) == 1
