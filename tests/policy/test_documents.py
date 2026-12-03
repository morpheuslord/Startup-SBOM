"""Policy and exceptions files: parsing, validation, hostile input and the field vocabulary."""

from __future__ import annotations

import copy
import os
import re
from collections.abc import Callable
from pathlib import Path

import pytest
from policydata import TODAY

from startup_sbom.errors import ExceptionsError, InputError, PolicyError
from startup_sbom.policy.documents import MAX_FILE_BYTES, ExceptionsDocument, PolicyDocument
from startup_sbom.policy.findings import Vocabulary

REPO = Path(__file__).resolve().parents[2]
GOOD_EXCEPTION = """\
version: 1
exceptions:
  - match: { vuln: CVE-2024-6387, purl: "pkg:deb/debian/openssh-server" }
    reason: "Port 22 not exposed; compensating control: bastion only"
    owner: platform-team
    ticket: SEC-1234
    approved_by: ciso-delegate
    expires: 2027-03-31
"""


def rule(when: str, action: str = "fail", rid: str = "r1") -> str:
    return f"version: 1\nrules:\n  - id: {rid}\n    when: {when}\n    action: {action}\n"


# --------------------------------------------------------------------- the shipped samples
def test_shipped_samples_parse() -> None:
    pol = PolicyDocument.from_file(REPO / "policy" / "startup-sbom.policy.yaml")
    assert [r.id for r in pol.rules] == ["no-kev-reachable-root", "epss-high-exposed", "eol-distro"]
    assert pol.sha256 is not None
    assert len(pol.sha256) == 64
    assert pol.path is not None
    assert pol.path.endswith("startup-sbom.policy.yaml")
    excs = ExceptionsDocument.from_file(REPO / "policy" / "startup-sbom-exceptions.example.yaml")
    assert excs.exceptions[0].match.purl == "pkg:deb/debian/openssh-server"
    assert excs.exceptions[0].expires.isoformat() == "2027-03-31"


def test_from_text_has_no_path_or_hash() -> None:
    doc = PolicyDocument.from_text(rule("{kev: true}"))
    assert doc.path is None
    assert doc.sha256 is None


def test_empty_rule_list_is_allowed() -> None:
    assert PolicyDocument.from_text("version: 1\nrules: []\n").rules == []
    assert PolicyDocument.from_text("version: 1\n").rules == []


# --------------------------------------------------------------------- bad policies
BAD_POLICIES = [
    (rule("{kevv: true}"), "unknown field 'kevv'"),
    (rule("{kev: 'yes'}"), "kev takes true or false"),
    (rule("{kev: 1}"), "kev takes true or false"),
    (rule("{epss_gte: high}"), "epss_gte takes a number"),
    (rule("{epss_gte: true}"), "epss_gte takes a number"),
    (rule("{severity: urgent}"), "unknown value"),
    (rule("{severity_gte: urgent}"), "unknown severity"),
    (rule("{chain_reaches: [moon]}"), "unknown value"),
    (rule("{ssvc: []}"), "takes a value or a list"),
    (rule("{package: [[nested]]}"), "takes a value or a list"),
    (rule("{package: true}"), "takes text"),
    (rule("{package: {a: b}}"), "takes a value or a list"),
    (rule("{purl: not-a-purl}"), "not a valid package URL"),
    (rule("{}"), "at least 1"),
    (rule("{kev: true}", action="block"), "action"),
    (rule("{kev: true}", rid="has space"), "id"),
    (rule("{kev: true}", rid="'-leading-dash'"), "id"),
    (rule("{kev: true}", rid="x" * 65), "id"),
    (rule("{kev: true}") + "  - id: r1\n    when: {kev: false}\n    action: warn\n", "duplicate"),
    ("version: 2\nrules: []\n", "version"),
    ("version: '1'\nrules: []\n", "version"),
    ("rules: []\n", "version"),
    ("version: 1\nrules: []\nextra: 1\n", "extra"),
    ("version: 1\nrules:\n  - id: a\n    when: {kev: true}\n    action: fail\n    x: 1\n", "x"),
    ("version: 1\nrules: {a: 1}\n", "rules"),
    ("- version: 1\n", "must be a mapping"),
    ("", "must be a mapping"),
    ("just a string", "must be a mapping"),
    ("version: 1\nrules: [\n", "not valid YAML"),
    ("a: &x [1]\nb: *x\n", "anchors and aliases"),
    ("version: !!python/object/apply:os.system ['true']\n", "not valid YAML"),
    ("version: 1\n\t- bad", "not valid YAML"),
    ("version: 1\nrules: " + "[" * 5000 + "]" * 5000 + "\n", "too deeply"),
]


@pytest.mark.parametrize(("text", "message"), BAD_POLICIES, ids=range(len(BAD_POLICIES)))
def test_bad_policies_are_rejected(text: str, message: str) -> None:
    with pytest.raises(PolicyError) as info:
        PolicyDocument.from_text(text)
    assert re.search(re.escape(message), str(info.value), re.IGNORECASE), str(info.value)


def test_policy_errors_are_input_errors() -> None:
    assert issubclass(PolicyError, InputError)
    assert issubclass(ExceptionsError, InputError)


# --------------------------------------------------------------------- bad exceptions
BAD_EXCEPTIONS = [
    ("    owner: platform-team\n", "", "owner"),
    (
        'reason: "Port 22 not exposed; compensating control: bastion only"\n',
        'reason: "   "\n',
        "reason",
    ),
    # An impossible date fails in the YAML loader; its wording comes from Python and varies.
    ("expires: 2027-03-31\n", "expires: 2027-02-30\n", "is not valid YAML"),
    ("expires: 2027-03-31\n", "expires: next year\n", "expires"),
    ("    expires: 2027-03-31\n", "", "expires"),
    ("    approved_by: ciso-delegate\n", "", "approved_by"),
    (
        '{ vuln: CVE-2024-6387, purl: "pkg:deb/debian/openssh-server" }',
        "{}",
        "at least one of: id, vuln, purl",
    ),
    ('{ vuln: CVE-2024-6387, purl: "pkg:deb/debian/openssh-server" }', "{ cve: X }", "cve"),
    (
        '{ vuln: CVE-2024-6387, purl: "pkg:deb/debian/openssh-server" }',
        "{ purl: openssh }",
        "not a valid package URL",
    ),
    ("ticket: SEC-1234\n", "ticket: SEC-1234\n    note: extra\n", "note"),
]


@pytest.mark.parametrize(("old", "new", "message"), BAD_EXCEPTIONS, ids=range(len(BAD_EXCEPTIONS)))
def test_bad_exceptions_are_rejected(old: str, new: str, message: str) -> None:
    assert old in GOOD_EXCEPTION
    with pytest.raises(ExceptionsError, match=re.escape(message)):
        ExceptionsDocument.from_text(GOOD_EXCEPTION.replace(old, new))


def test_exception_strings_are_trimmed_and_bounded() -> None:
    doc = ExceptionsDocument.from_text(
        GOOD_EXCEPTION.replace("owner: platform-team", "owner: '  x  '")
    )
    assert doc.exceptions[0].owner == "x"
    with pytest.raises(ExceptionsError, match="reason"):
        ExceptionsDocument.from_text(
            GOOD_EXCEPTION.replace(
                '"Port 22 not exposed; compensating control: bastion only"', "r" * 2001
            )
        )


def test_quoted_date_and_timestamp_both_work() -> None:
    quoted = ExceptionsDocument.from_text(GOOD_EXCEPTION.replace("2027-03-31", "'2027-03-31'"))
    assert quoted.exceptions[0].expires.isoformat() == "2027-03-31"
    midnight = ExceptionsDocument.from_text(
        GOOD_EXCEPTION.replace("2027-03-31", "2027-03-31T00:00:00Z")
    )
    assert midnight.exceptions[0].expires.isoformat() == "2027-03-31"
    assert TODAY.year == 2026


# --------------------------------------------------------------------- files
def test_file_problems(write: Callable[[str, str | bytes], Path], tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="cannot open policy"):
        PolicyDocument.from_file(tmp_path / "missing.yaml")
    with pytest.raises(ExceptionsError, match="not a regular file"):
        ExceptionsDocument.from_file(tmp_path)
    big = write("big.yaml", "#" * (MAX_FILE_BYTES + 1))
    with pytest.raises(PolicyError, match="larger than"):
        PolicyDocument.from_file(big)
    with pytest.raises(PolicyError, match="larger than"):
        PolicyDocument.from_text("#" * (MAX_FILE_BYTES + 1))
    garbage = write("garbage.yaml", b"\xff\xfe\x00\x00\x80binary")
    with pytest.raises(PolicyError, match="not valid YAML"):
        PolicyDocument.from_file(garbage)
    empty = write("empty.yaml", "")
    with pytest.raises(ExceptionsError, match="must be a mapping"):
        ExceptionsDocument.from_file(empty)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions and FIFOs")
def test_unreadable_and_special_files(
    write: Callable[[str, str | bytes], Path], tmp_path: Path
) -> None:
    fifo = tmp_path / "fifo.yaml"
    os.mkfifo(fifo)
    with pytest.raises(PolicyError, match="not a regular file"):
        PolicyDocument.from_file(fifo)  # never blocks: refused before opening
    if os.geteuid() != 0:
        locked = write("locked.yaml", "version: 1\n")
        locked.chmod(0)
        try:
            with pytest.raises(PolicyError, match="cannot read policy"):
                PolicyDocument.from_file(locked)
        finally:
            locked.chmod(0o600)


def test_symlinked_file_is_followed_like_any_cli_path(
    write: Callable[[str, str | bytes], Path], tmp_path: Path
) -> None:
    real = write("real.yaml", "version: 1\nrules: []\n")
    link = tmp_path / "link.yaml"
    link.symlink_to(real)
    assert PolicyDocument.from_file(link).rules == []


# --------------------------------------------------------------------- vocabulary
def test_vocabulary_matches_the_native_schema() -> None:
    from startup_sbom.models import Report

    Vocabulary.check(Report.model_json_schema())  # raises on drift


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda s: s["$defs"]["Vulnerability"]["properties"].pop("kev"), "Vulnerability.kev"),
        (lambda s: s["$defs"].pop("AttackChain"), "AttackChain"),
        (lambda s: s["$defs"]["Severity"].pop("enum"), "enum Severity"),
        (lambda s: s["properties"].pop("attack_chains"), "Report.attack_chains"),
    ],
)
def test_vocabulary_drift_is_detected(mutate: Callable[[dict], object], message: str) -> None:
    from startup_sbom.models import Report

    schema = copy.deepcopy(Report.model_json_schema())
    mutate(schema)
    with pytest.raises(PolicyError, match=re.escape(message)):
        Vocabulary.check(schema)


def test_docs_list_the_generated_vocabulary() -> None:
    text = (REPO / "Docs" / "policy.md").read_text(encoding="utf-8")
    start = text.index("<!-- policy-fields:start -->\n") + len("<!-- policy-fields:start -->\n")
    end = text.index("<!-- policy-fields:end -->")
    assert text[start:end] == Vocabulary.markdown(), "regenerate with `startup-sbom policy fields`"


def test_every_field_names_where_it_applies() -> None:
    names = [f.name for f in Vocabulary.FIELDS]
    assert len(names) == len(set(names))
    assert all(f.applies_to and f.sources and f.description for f in Vocabulary.FIELDS)
