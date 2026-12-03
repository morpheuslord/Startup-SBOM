"""The benchmark's metric core: package comparison, CVE identity, overlap, KEV, triage."""

from __future__ import annotations

import pytest
from bench.metrics import (
    NAME_SAMPLE,
    Finding,
    FindingSet,
    KevRecall,
    Overlap,
    PackageComparison,
    PackageRef,
    PackageSet,
    TriageSummary,
    ratio,
    report_findings,
    report_packages,
    vuln_keys,
)

from startup_sbom.models import Report, SSVCDecision


def pkgs(*pairs: tuple[str, str]) -> PackageSet:
    return PackageSet(PackageRef.of(n, v) for n, v in pairs)


def finding(tool: str, vuln: str, *aliases: str, pkg: str = "p", sev: str = "high") -> Finding:
    return Finding(tool, pkg, "1", vuln, vuln_keys(vuln, aliases), sev)


# --------------------------------------------------------------------------- ratio
@pytest.mark.parametrize(
    ("part", "whole", "expected"),
    [(1, 2, 0.5), (0, 5, 0.0), (3, 3, 1.0), (0, 0, None), (5, 0, None), (1, 3, 0.3333)],
)
def test_ratio(part: int, whole: int, expected: float | None) -> None:
    assert ratio(part, whole) == expected


# --------------------------------------------------------------------------- packages
@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("0:1.2-3", "1.2-3"),
        ("1:1.2-3", "1:1.2-3"),
        (" 0:1.2 ", "1.2"),
        ("10:2", "10:2"),
        ("1.2-3", "1.2-3"),
        ("", ""),
        ("0:", ""),
    ],
)
def test_package_ref_drops_only_a_zero_epoch(version: str, expected: str) -> None:
    assert PackageRef.of(" name ", version) == PackageRef("name", expected)


@pytest.mark.parametrize(
    ("name", "folded"),
    [("PyYAML", "pyyaml"), ("typing_extensions", "typing-extensions"), (" Foo_Bar ", "foo-bar")],
)
def test_package_ref_folds_language_names_only_when_asked(name: str, folded: str) -> None:
    assert PackageRef.of(name, "0:1", fold=True) == PackageRef(folded, "1")
    assert PackageRef.of(name, "1").name == name.strip()


def test_package_set_union() -> None:
    both = pkgs(("a", "1")) | pkgs(("a", "1"), ("b", "2"))
    assert both.refs == {PackageRef("a", "1"), PackageRef("b", "2")}
    assert len(PackageSet() | PackageSet()) == 0


def test_package_set_ignores_nameless_refs_and_duplicates() -> None:
    s = PackageSet([PackageRef.of("a", "1"), PackageRef.of("a", "0:1"), PackageRef.of("", "9")])
    assert len(s) == 1
    assert s.names == {"a"}


def test_compare_perfect_match() -> None:
    truth = pkgs(("a", "1"), ("b", "2"))
    result = truth.compare(pkgs(("b", "2"), ("a", "0:1")))
    assert (result.truth, result.found, result.exact) == (2, 2, 2)
    assert (result.missing, result.extra, result.version_mismatch) == (0, 0, 0)
    assert result.recall == 1.0
    assert result.precision == 1.0


def test_compare_counts_missing_extra_and_other_versions() -> None:
    truth = pkgs(("a", "1"), ("b", "2"), ("c", "3"))
    found = pkgs(("a", "1"), ("b", "2.0"), ("z", "9"))
    result = truth.compare(found)
    assert result.exact == 1
    assert result.version_mismatch == 1
    assert result.mismatch_names == ["b"]
    assert result.missing_names == ["c"]
    assert result.extra_names == ["z"]
    assert result.recall == pytest.approx(0.3333)
    assert result.precision == pytest.approx(0.3333)


def test_compare_same_name_two_versions_counts_the_name_once() -> None:
    # multi-arch or a duplicate install: one name, the DB has both versions
    truth = pkgs(("libc6", "2.36"), ("libc6", "2.35"))
    result = truth.compare(pkgs(("libc6", "2.36")))
    assert (result.truth, result.found, result.exact, result.version_mismatch) == (1, 1, 1, 0)


def test_compare_with_empty_sides() -> None:
    empty = PackageSet()
    nothing = empty.compare(empty)
    assert nothing.recall is None
    assert nothing.precision is None
    tool_found_nothing = pkgs(("a", "1")).compare(empty)
    assert tool_found_nothing.recall == 0.0
    assert tool_found_nothing.precision is None
    no_truth = empty.compare(pkgs(("a", "1")))
    assert no_truth.recall is None
    assert no_truth.precision == 0.0
    assert no_truth.extra_names == ["a"]


def test_compare_name_samples_are_capped_and_sorted() -> None:
    truth = PackageSet(PackageRef.of(f"p{i:03d}", "1") for i in range(NAME_SAMPLE * 3))
    result = truth.compare(PackageSet())
    assert result.missing == NAME_SAMPLE * 3
    assert len(result.missing_names) == NAME_SAMPLE
    assert result.missing_names == sorted(result.missing_names)


def test_comparison_round_trips_through_json_with_computed_fields() -> None:
    result = pkgs(("a", "1"), ("b", "1")).compare(pkgs(("a", "1")))
    dumped = result.model_dump_json()
    assert '"recall":0.5' in dumped
    again = PackageComparison.model_validate_json(dumped)
    assert again == result
    assert again.recall == 0.5


# --------------------------------------------------------------------------- identity
@pytest.mark.parametrize(
    ("primary", "aliases", "expected"),
    [
        ("CVE-2024-1", [], {"CVE-2024-1"}),
        ("CVE-2024-12345", [], {"CVE-2024-12345"}),
        ("GHSA-xxxx-yyyy-zzzz", ["CVE-2024-12345"], {"CVE-2024-12345"}),
        ("DEBIAN-CVE-2024-6387", [], {"CVE-2024-6387"}),
        ("ALAS2023-2024-001", ["CVE-2024-1111", "CVE-2024-2222"],
         {"CVE-2024-1111", "CVE-2024-2222"}),
        ("GHSA-xxxx-yyyy-zzzz", [], {"GHSA-xxxx-yyyy-zzzz"}),
        ("  CVE-2024-12345  ", ["  "], {"CVE-2024-12345"}),
        ("cve-2024-12345", [], {"cve-2024-12345"}),  # not canonical: kept as its own id
        ("", [], {""}),
    ],
)  # fmt: skip
def test_vuln_keys(primary: str, aliases: list[str], expected: set[str]) -> None:
    assert vuln_keys(primary, aliases) == frozenset(expected)


def test_finding_set_keys_and_summary() -> None:
    fs = FindingSet(
        "t",
        [
            finding("t", "CVE-2024-11111", pkg="a"),
            finding("t", "CVE-2024-11111", pkg="b", sev="HIGH"),
            finding("t", "ALAS-1", "CVE-2024-22222", "CVE-2024-33333", sev=""),
        ],
    )
    assert len(fs) == 3
    assert fs.keys == {"CVE-2024-11111", "CVE-2024-22222", "CVE-2024-33333"}
    summary = fs.summary()
    assert summary.raw_matches == 3
    assert summary.unique_vulns == 3
    assert summary.by_severity == {"high": 2, "unknown": 1}


def test_empty_finding_set() -> None:
    summary = FindingSet("t").summary()
    assert (summary.raw_matches, summary.unique_vulns, summary.by_severity) == (0, 0, {})


# --------------------------------------------------------------------------- overlap
def test_overlap_three_tools() -> None:
    sets = {
        "a": frozenset({"1", "2", "3"}),
        "b": frozenset({"2", "3", "4"}),
        "c": frozenset({"3", "5"}),
    }
    o = Overlap.compute(sets)
    assert o.tools == ["a", "b", "c"]
    assert o.unique == {"a": 3, "b": 3, "c": 2}
    assert o.only == {"a": 1, "b": 1, "c": 1}
    assert o.pairwise == {"a & b": 2, "a & c": 1, "b & c": 1}
    assert o.all_tools == 1
    assert o.union == 5


def test_overlap_degenerate_inputs() -> None:
    empty = Overlap.compute({})
    assert (empty.tools, empty.union, empty.all_tools, empty.pairwise) == ([], 0, 0, {})
    single = Overlap.compute({"a": frozenset({"1"})})
    assert single.only == {"a": 1}
    assert single.all_tools == 1
    assert single.pairwise == {}
    nothing_found = Overlap.compute({"a": frozenset(), "b": frozenset()})
    assert nothing_found.union == 0
    assert nothing_found.only == {"a": 0, "b": 0}


# --------------------------------------------------------------------------- KEV
KEV = frozenset({"CVE-1", "CVE-2", "CVE-3", "CVE-4"})


def test_kev_recall_counts_what_others_found() -> None:
    sets = {
        "ss": frozenset({"CVE-1", "CVE-4", "CVE-9"}),
        "trivy": frozenset({"CVE-1", "CVE-2"}),
        "grype": frozenset({"CVE-2", "CVE-3", "CVE-9"}),
    }
    k = KevRecall.compute("ss", sets, KEV)
    assert k.reference == 3
    assert k.found == 1
    assert k.missed == ["CVE-2", "CVE-3"]
    assert k.subject_only == ["CVE-4"]
    assert k.subject_kev == 2
    assert k.recall == pytest.approx(0.3333)


def test_kev_recall_when_nobody_finds_kev() -> None:
    k = KevRecall.compute("ss", {"ss": frozenset({"CVE-9"}), "t": frozenset()}, KEV)
    assert (k.reference, k.found, k.recall, k.missed) == (0, 0, None, [])


def test_kev_recall_subject_absent_or_alone_or_empty_catalog() -> None:
    absent = KevRecall.compute("ss", {"t": frozenset({"CVE-1"})}, KEV)
    assert (absent.reference, absent.found, absent.missed) == (1, 0, ["CVE-1"])
    alone = KevRecall.compute("ss", {"ss": frozenset({"CVE-1"})}, KEV)
    assert (alone.reference, alone.subject_only) == (0, ["CVE-1"])
    no_catalog = KevRecall.compute("ss", {"ss": KEV, "t": KEV}, frozenset())
    assert (no_catalog.reference, no_catalog.subject_kev) == (0, 0)


# --------------------------------------------------------------------------- report
def test_report_findings_skip_fixed_and_not_affected(report: Report) -> None:
    fs = report_findings(report)
    ids = {f.vuln_id for f in fs.findings}
    assert "CVE-2022-9999" not in ids  # not_affected in the synthetic report
    assert len(fs) == sum(1 for v in report.vulnerabilities if v.status.value != "not_affected")
    sshd = next(f for f in fs.findings if f.vuln_id == "CVE-2024-6387")
    assert sshd.keys == {"CVE-2024-6387"}  # DEBIAN-CVE alias folds into the same CVE
    assert sshd.tool == "startup-sbom"


def test_report_packages_splits_os_and_language(report: Report) -> None:
    from startup_sbom.models import Package, PackageType

    extra = Package(id="pkg:pypi/py-x@1", type=PackageType.PYPI, name="Py_X", version="1")
    packages, language = report_packages(
        report.model_copy(update={"packages": [*report.packages, extra]})
    )
    assert language.refs == {PackageRef("py-x", "1")}
    assert PackageRef.of("openssh-server", "1:9.2p1-2+deb12u3") in packages.refs
    assert "Py_X" not in packages.names


def test_triage_summary(report: Report) -> None:
    t = TriageSummary.from_report(report, kev=frozenset({"CVE-2024-3094"}))
    assert t.threats == 4
    assert (t.act, t.attend) == (1, 1)
    assert t.actionable_vulns == 2  # CVE-2024-6387 (Act) and CVE-2024-3094 (Attend)
    assert t.actionable_kev == 1
    assert t.by_reachability["network_service"] == 1


def test_triage_summary_of_an_empty_or_unscored_report(report: Report) -> None:
    empty = TriageSummary.from_report(report.model_copy(update={"threats": []}))
    assert (empty.threats, empty.actionable_vulns, empty.by_reachability) == (0, 0, {})
    unscored = report.model_copy(
        update={"threats": [t.model_copy(update={"ssvc": None}) for t in report.threats]}
    )
    t = TriageSummary.from_report(unscored)
    assert (t.threats, t.act, t.attend, t.actionable_vulns) == (4, 0, 0, 0)


def test_triage_threat_pointing_at_unknown_vulnerability(report: Report) -> None:
    act = next(t for t in report.threats if t.ssvc and t.ssvc.decision is SSVCDecision.ACT)
    orphan = act.model_copy(update={"vulnerability": "GHSA-orph-an00-0000"})
    t = TriageSummary.from_report(report.model_copy(update={"threats": [orphan]}))
    assert t.actionable_vulns == 1  # counted under its own id
