"""Turning Trivy, Grype and package-manager output into comparable sets."""

from __future__ import annotations

from typing import Any

import pytest
from bench.config import ImageSpec, PackageDb, Pins, ToolImage
from bench.groundtruth import PROBES, ApkProbe, DistrolessDpkgProbe, DpkgProbe, RpmProbe
from bench.metrics import PackageRef
from bench.scanners import GrypeScanner, TrivyScanner

D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64


def pins() -> Pins:
    return Pins(
        resolved="2026-12-03",
        trivy=ToolImage(ref="aquasec/trivy:0", digest=D1),
        grype=ToolImage(ref="anchore/grype:v0", digest=D1),
        images=[
            ImageSpec(name="debian", ref="debian:12", digest=D1, pkgdb=PackageDb.DPKG),
            ImageSpec(
                name="distroless",
                ref="gcr.io/distroless/base-debian12",
                digest=D2,
                pkgdb=PackageDb.DPKG_STATUS_D,
                helper="debian",
            ),
        ],
    )


# --------------------------------------------------------------------------- trivy
TRIVY: dict[str, Any] = {
    "Results": [
        {
            "Target": "img (debian 12)",
            "Class": "os-pkgs",
            "Packages": [
                {"Name": "bash", "Version": "5.2.15-2+b7"},
                {"Name": "tar", "Version": "1.34+dfsg-1.2+deb12u1", "Epoch": 0},
                {"Name": "bsdutils", "Version": "2.38.1", "Release": "5+deb12u3", "Epoch": 1},
                "garbage",
            ],
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-11111",
                    "PkgName": "bash",
                    "InstalledVersion": "5.2.15-2+b7",
                    "Severity": "HIGH",
                },
                {"VulnerabilityID": "", "PkgName": "tar"},
                {"PkgName": "tar"},
                None,
                {"VulnerabilityID": "DEBIAN-CVE-2024-22222", "PkgName": "tar"},
            ],
        },
        {
            "Target": "Python",
            "Class": "lang-pkgs",
            "Packages": [{"Name": "pip", "Version": "24"}, {"Name": "wheel", "Version": "1"}],
            "Vulnerabilities": [
                {"VulnerabilityID": "GHSA-aaaa-bbbb-cccc", "PkgName": "pip", "Severity": "LOW"}
            ],
        },
        {"Target": "secrets", "Class": "secret"},
        "garbage",
    ]
}


def test_trivy_parse() -> None:
    packages, language, findings = TrivyScanner.parse(TRIVY)
    assert packages.refs == {
        PackageRef("bash", "5.2.15-2+b7"),
        PackageRef("tar", "1.34+dfsg-1.2+deb12u1"),
        PackageRef("bsdutils", "1:2.38.1-5+deb12u3"),
    }
    assert language.refs == {PackageRef("pip", "24"), PackageRef("wheel", "1")}
    assert [f.vuln_id for f in findings.findings] == [
        "CVE-2024-11111",
        "DEBIAN-CVE-2024-22222",
        "GHSA-aaaa-bbbb-cccc",
    ]
    assert findings.keys == {"CVE-2024-11111", "CVE-2024-22222", "GHSA-aaaa-bbbb-cccc"}
    assert findings.findings[0].severity == "high"
    assert findings.findings[1].severity == "unknown"


@pytest.mark.parametrize("doc", [None, {}, [], "x", {"Results": None}, {"Results": "x"}, 42])
def test_trivy_parse_tolerates_junk(doc: Any) -> None:
    packages, language, findings = TrivyScanner.parse(doc)
    assert (len(packages), len(language), len(findings)) == (0, 0, 0)


# --------------------------------------------------------------------------- grype
GRYPE: dict[str, Any] = {
    "matches": [
        {
            "vulnerability": {"id": "CVE-2024-11111", "severity": "High"},
            "relatedVulnerabilities": [{"id": "CVE-2024-11111"}],
            "artifact": {"name": "bash", "version": "5.2.15-2+b7", "type": "deb"},
        },
        {
            "vulnerability": {"id": "ALAS2023-2024-001", "severity": "Medium"},
            "relatedVulnerabilities": [{"id": "CVE-2024-33333"}, {"id": "CVE-2024-44444"}, "x"],
            "artifact": {"name": "curl", "version": "8.0"},
        },
        {"vulnerability": {}, "artifact": {"name": "x"}},
        {"artifact": {"name": "y"}},
        "garbage",
    ]
}


def lib(name: str, version: str, purl: str | None) -> dict[str, str]:
    comp = {"type": "library", "name": name, "version": version}
    return comp if purl is None else {**comp, "purl": purl}


GRYPE_CDX: dict[str, Any] = {
    "components": [
        {"type": "operating-system", "name": "debian", "version": "12"},
        {"type": "file", "name": "/bin/bash"},
        lib("bash", "5.2.15-2+b7", "pkg:deb/debian/bash@5.2.15-2+b7"),
        lib("glibc", "0:2.34-100.el9", "pkg:rpm/redhat/glibc@2.34"),
        lib("musl", "1.2.5-r3", "pkg:apk/alpine/musl@1.2.5-r3"),
        lib("requests", "2.32", "pkg:pypi/requests@2.32"),
        lib("no-purl", "1", None),
        "garbage",
    ]
}


def test_grype_parse() -> None:
    packages, language, findings = GrypeScanner.parse(GRYPE, GRYPE_CDX)
    assert packages.refs == {
        PackageRef("bash", "5.2.15-2+b7"),
        PackageRef("glibc", "2.34-100.el9"),
        PackageRef("musl", "1.2.5-r3"),
    }
    # requests, and the component without a purl
    assert language.names == {"requests", "no-purl"}
    assert len(findings) == 2
    assert findings.keys == {"CVE-2024-11111", "CVE-2024-33333", "CVE-2024-44444"}
    assert findings.findings[1].vuln_id == "ALAS2023-2024-001"
    assert findings.findings[1].severity == "medium"


@pytest.mark.parametrize("doc", [None, {}, [], {"matches": None}, {"components": 3}, "x"])
def test_grype_parse_tolerates_junk(doc: Any) -> None:
    packages, language, findings = GrypeScanner.parse(doc, doc)
    assert (len(packages), len(language), len(findings)) == (0, 0, 0)


# --------------------------------------------------------------------------- probes
def test_dpkg_probe_keeps_only_installed_packages() -> None:
    out = (
        "bash\t5.2.15-2+b7\tii \n"
        "libfoo\t1.0\trc \n"  # removed, config files left
        "half\t2.0\tiU \n"  # unpacked, not configured
        "held\t3.0\thi \n"  # on hold but installed
        "\n"
        "short\t1.0\n"
        "weird\t1.0\ti\n"
        "\t1.0\tii \n"
        "epoch\t1:2.0-1\tii \n"
    )
    assert DpkgProbe().parse(out).refs == {
        PackageRef("bash", "5.2.15-2+b7"),
        PackageRef("held", "3.0"),
        PackageRef("epoch", "1:2.0-1"),
    }


def test_rpm_probe_drops_gpg_pubkey_and_zero_epoch() -> None:
    out = (
        "bash\t0:5.1.8-9.el9\tx86_64\n"
        "shadow-utils\t2:4.9-9.el9\tx86_64\n"
        "gpg-pubkey\t0:fd431d51-4ae0493b\t(none)\n"
        "broken line\n"
        "glibc\t0:2.34-100.el9\ti686\n"
        "glibc\t0:2.34-100.el9\tx86_64\n"
    )
    probe = RpmProbe()
    assert probe.parse(out).refs == {
        PackageRef("bash", "5.1.8-9.el9"),
        PackageRef("shadow-utils", "2:4.9-9.el9"),
        PackageRef("glibc", "2.34-100.el9"),
    }
    assert probe.parse("").refs == frozenset()


def test_apk_probe_splits_name_and_version() -> None:
    out = (
        "musl-1.2.5-r3\n"
        "busybox-binsh-1.36.1-r31\n"
        "ca-certificates-bundle-20241121-r1\n"
        "WARNING: opening /etc/apk/repositories\n"
        "noversion\n"
        "-1.0-r0\n"
        "pkg-1.0-x1\n"
        "  libcrypto3-3.3.2-r0  \n"
    )
    assert ApkProbe().parse(out).refs == {
        PackageRef("musl", "1.2.5-r3"),
        PackageRef("busybox-binsh", "1.36.1-r31"),
        PackageRef("ca-certificates-bundle", "20241121-r1"),
        PackageRef("libcrypto3", "3.3.2-r0"),
    }


def test_probe_containers_run_the_image_offline_with_its_own_tools() -> None:
    p = pins()
    debian = p.image("debian")
    spec = DpkgProbe().container(debian, p)
    assert spec.image == debian.pinned
    assert spec.entrypoint == "dpkg-query"
    assert spec.network == "none"
    assert RpmProbe().container(debian, p).entrypoint == "rpm"
    assert ApkProbe().container(debian, p).args == ["info", "-v"]


def test_distroless_probe_reads_the_target_through_a_helper() -> None:
    p = pins()
    spec = DistrolessDpkgProbe().container(p.image("distroless"), p)
    assert spec.image == p.image("debian").pinned
    assert spec.network == "none"
    [mount] = spec.mounts
    assert mount.image
    assert (
        mount.arg() == f"type=image,source={p.image('distroless').pinned},target=/target,readonly"
    )
    with pytest.raises(ValueError, match="helper"):
        DistrolessDpkgProbe().container(p.image("debian"), p)


def test_every_package_db_has_a_probe() -> None:
    assert set(PROBES) == set(PackageDb)
    assert all(probe.kind is kind for kind, probe in PROBES.items())
