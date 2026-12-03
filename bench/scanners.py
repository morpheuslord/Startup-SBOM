"""The three scanners under test and how their output becomes comparable numbers.

Every scanner reads the same ``docker save`` archive.  Trivy and Grype run from their
official images pinned by digest, with their databases downloaded beforehand and the
network switched off for the measured run.  Startup-SBOM runs from this checkout: once
online (fills its OSV cache, timed as the cold run) and once ``--offline`` (measured).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from bench.config import ImageSpec, Pins, ToolImage
from bench.docker import ContainerSpec, Docker, Mount
from bench.measure import HostProcess, Measurement
from bench.metrics import (
    OS_PACKAGE_TYPES,
    Finding,
    FindingSet,
    PackageRef,
    PackageSet,
    report_findings,
    report_packages,
    vuln_keys,
)
from startup_sbom import __version__ as startup_sbom_version
from startup_sbom.models import Report
from startup_sbom.net import HttpClient
from startup_sbom.vulns import feed_status, update_feeds


@dataclass(frozen=True, slots=True)
class Workspace:
    """Scratch layout of one run: archives, raw tool outputs and tool caches."""

    root: Path

    def archive(self, image: ImageSpec) -> Path:
        return self.root / "archives" / f"{image.name}.tar"

    def out(self, image: ImageSpec) -> Path:
        return self.root / "out" / image.name

    def cache(self, tool: str) -> Path:
        return self.root / "cache" / tool

    @property
    def scratch(self) -> Path:
        return self.root / "scratch"

    def prepare(self, images: list[ImageSpec]) -> None:
        for path in (self.root / "archives", self.scratch):
            path.mkdir(parents=True, exist_ok=True)
        for tool in ("trivy", "grype", "startup-sbom"):
            self.cache(tool).mkdir(parents=True, exist_ok=True)
        for image in images:
            self.out(image).mkdir(parents=True, exist_ok=True)


@dataclass(slots=True)
class ScanOutcome:
    """What one scanner reported for one image, before comparison."""

    packages: PackageSet
    language: PackageSet  # Python, npm, Go, Java, Rust... (no package-DB truth)
    findings: FindingSet
    measurement: Measurement
    cold_measurement: Measurement | None = None
    report: Report | None = None  # Startup-SBOM only: kept for the triage numbers
    notes: list[str] = field(default_factory=list)


class Scanner(ABC):
    """One tool under test."""

    name: ClassVar[str]

    def __init__(self, docker: Docker, pins: Pins, workspace: Workspace) -> None:
        self.docker = docker
        self.pins = pins
        self.workspace = workspace

    @abstractmethod
    def prepare(self) -> None:
        """Download or refresh the tool's vulnerability data (not timed)."""

    @abstractmethod
    def version(self) -> str: ...

    @abstractmethod
    def snapshot(self) -> dict[str, Any]:
        """Which intelligence the tool used, as precisely as it can say."""

    @abstractmethod
    def scan(self, image: ImageSpec) -> ScanOutcome: ...

    @staticmethod
    def _load_json(path: Path) -> Any:
        return json.loads(path.read_text(encoding="utf-8"))


class ContainerScanner(Scanner):
    """A scanner shipped as an official container image."""

    tool_key: ClassVar[str]  # "trivy" | "grype" in pins.json

    @property
    def tool(self) -> ToolImage:
        image: ToolImage = getattr(self.pins, self.tool_key)
        return image

    def container(
        self,
        args: list[str],
        *,
        image: ImageSpec | None = None,
        env: dict[str, str] | None = None,
        network: str = "none",
    ) -> ContainerSpec:
        """The tool's container with its cache, scratch space and (for a scan) the
        image's archive and output directory mounted, running as the calling user."""
        mounts = [
            Mount(str(self.workspace.cache(self.name)), "/cache"),
            Mount(str(self.workspace.scratch), "/scratch"),
        ]
        if image is not None:
            mounts += [
                Mount(str(self.workspace.archive(image).parent), "/in", read_only=True),
                Mount(str(self.workspace.out(image)), "/out"),
            ]
        return ContainerSpec(
            image=self.tool.pinned,
            args=args,
            mounts=mounts,
            env={"HOME": "/scratch", "TMPDIR": "/scratch", **(env or {})},
            network=network,
            user=f"{os.getuid()}:{os.getgid()}",
        )


class TrivyScanner(ContainerScanner):
    name = "trivy"
    tool_key = "trivy"

    def prepare(self) -> None:
        # The Java DB is needed as soon as an image holds a .jar (nginx does).
        for only in ("--download-db-only", "--download-java-db-only"):
            self.docker.run(
                self.container(
                    ["--cache-dir", "/cache", "image", only, "--quiet"], network="bridge"
                ),
                timeout=1800,
            )

    def version(self) -> str:
        return str(self._version_doc().get("Version", "?"))

    def snapshot(self) -> dict[str, Any]:
        db = self._version_doc().get("VulnerabilityDB")
        return {"vulnerability_db": db if isinstance(db, dict) else None}

    def _version_doc(self) -> dict[str, Any]:
        out = self.docker.run(self.container(["--cache-dir", "/cache", "version", "-f", "json"]))
        doc = json.loads(out)
        return doc if isinstance(doc, dict) else {}

    def scan(self, image: ImageSpec) -> ScanOutcome:
        out = self.workspace.out(image)
        args = [
            "--cache-dir", "/cache", "image",
            "--input", f"/in/{self.workspace.archive(image).name}",
            "--skip-db-update", "--skip-java-db-update", "--offline-scan",
            "--scanners", "vuln", "--list-all-pkgs",
            "--format", "json", "--output", "/out/trivy.json", "--quiet",
        ]  # fmt: skip
        measurement = self.docker.run_measured(self.container(args, image=image), out / "trivy.log")
        packages, language, findings = self.parse(self._load_json(out / "trivy.json"))
        return ScanOutcome(packages, language, findings, measurement)

    @classmethod
    def parse(cls, doc: Any) -> tuple[PackageSet, PackageSet, FindingSet]:
        """Packages and matches from ``trivy image --format json --list-all-pkgs``."""
        refs: list[PackageRef] = []
        language: list[PackageRef] = []
        findings: list[Finding] = []
        results = doc.get("Results") if isinstance(doc, dict) else None
        for result in results if isinstance(results, list) else []:
            if not isinstance(result, dict):
                continue
            packages = result.get("Packages") or []
            os_pkgs = result.get("Class") == "os-pkgs"
            for pkg in packages if isinstance(packages, list) else []:
                if isinstance(pkg, dict):
                    (refs if os_pkgs else language).append(cls._package(pkg, fold=not os_pkgs))
            for vuln in result.get("Vulnerabilities") or []:
                if not isinstance(vuln, dict) or not vuln.get("VulnerabilityID"):
                    continue
                vid = str(vuln["VulnerabilityID"])
                findings.append(
                    Finding(
                        tool=cls.name,
                        package=str(vuln.get("PkgName", "")),
                        version=str(vuln.get("InstalledVersion", "")),
                        vuln_id=vid,
                        keys=vuln_keys(vid),
                        severity=str(vuln.get("Severity", "unknown")).lower(),
                    )
                )
        return PackageSet(refs), PackageSet(language), FindingSet(cls.name, findings)

    @staticmethod
    def _package(pkg: dict[str, Any], *, fold: bool = False) -> PackageRef:
        # Trivy splits RPM (and some deb) versions into Epoch / Version / Release.
        version = str(pkg.get("Version", ""))
        if pkg.get("Release"):
            version += f"-{pkg['Release']}"
        if pkg.get("Epoch"):
            version = f"{pkg['Epoch']}:{version}"
        return PackageRef.of(str(pkg.get("Name", "")), version, fold=fold)


class GrypeScanner(ContainerScanner):
    name = "grype"
    tool_key = "grype"
    ENV: ClassVar[dict[str, str]] = {
        "GRYPE_DB_CACHE_DIR": "/cache",
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    }

    def prepare(self) -> None:
        self.docker.run(
            self.container(["db", "update"], env=self.ENV, network="bridge"), timeout=3600
        )

    def version(self) -> str:
        out = self.docker.run(self.container(["version", "-o", "json"], env=self.ENV))
        doc = json.loads(out)
        return str(doc.get("version", "?")) if isinstance(doc, dict) else "?"

    def snapshot(self) -> dict[str, Any]:
        out = self.docker.run(self.container(["db", "status", "-o", "json"], env=self.ENV))
        doc = json.loads(out)
        keep = ("schemaVersion", "from", "built", "valid")
        return {"db": {k: doc.get(k) for k in keep} if isinstance(doc, dict) else None}

    def scan(self, image: ImageSpec) -> ScanOutcome:
        out = self.workspace.out(image)
        args = [
            f"docker-archive:/in/{self.workspace.archive(image).name}",
            "-o", "json=/out/grype.json",
            "-o", "cyclonedx-json=/out/grype.cdx.json",
            "--quiet",
        ]  # fmt: skip
        container = self.container(args, image=image, env=self.ENV)
        measurement = self.docker.run_measured(container, out / "grype.log")
        packages, language, findings = self.parse(
            self._load_json(out / "grype.json"), self._load_json(out / "grype.cdx.json")
        )
        return ScanOutcome(packages, language, findings, measurement)

    @classmethod
    def parse(cls, doc: Any, sbom: Any) -> tuple[PackageSet, PackageSet, FindingSet]:
        """Matches from ``-o json``; packages from the CycloneDX SBOM of the same run
        (Grype's JSON lists only packages that matched)."""
        refs: list[PackageRef] = []
        language: list[PackageRef] = []
        components = sbom.get("components") if isinstance(sbom, dict) else None
        for comp in components if isinstance(components, list) else []:
            if not isinstance(comp, dict) or comp.get("type") != "library":
                continue
            purl = str(comp.get("purl", ""))
            ptype = purl[4:].split("/", 1)[0] if purl.startswith("pkg:") else ""
            name, version = str(comp.get("name", "")), str(comp.get("version", ""))
            if ptype in OS_PACKAGE_TYPES:
                refs.append(PackageRef.of(name, version))
            else:
                language.append(PackageRef.of(name, version, fold=True))
        findings: list[Finding] = []
        matches = doc.get("matches") if isinstance(doc, dict) else None
        for match in matches if isinstance(matches, list) else []:
            if not isinstance(match, dict):
                continue
            vuln = match.get("vulnerability") or {}
            artifact = match.get("artifact") or {}
            vid = str(vuln.get("id", ""))
            if not vid:
                continue
            related = [
                str(r.get("id", ""))
                for r in match.get("relatedVulnerabilities") or []
                if isinstance(r, dict)
            ]
            findings.append(
                Finding(
                    tool=cls.name,
                    package=str(artifact.get("name", "")),
                    version=str(artifact.get("version", "")),
                    vuln_id=vid,
                    keys=vuln_keys(vid, related),
                    severity=str(vuln.get("severity", "unknown")).lower(),
                )
            )
        return PackageSet(refs), PackageSet(language), FindingSet(cls.name, findings)


class StartupSbomScanner(Scanner):
    name = "startup-sbom"

    @property
    def _env(self) -> dict[str, str]:
        return {"STARTUP_SBOM_CACHE_DIR": str(self.workspace.cache(self.name))}

    def _http(self, *, offline: bool) -> HttpClient:
        return HttpClient(offline=offline, cache_dir=self.workspace.cache(self.name))

    def prepare(self) -> None:
        # Start from an empty cache so the first image's cold run really is cold;
        # later images reuse OSV answers for packages they share, as a user's cache would.
        cache = self.workspace.cache(self.name)
        shutil.rmtree(cache, ignore_errors=True)
        cache.mkdir(parents=True)
        with self._http(offline=False) as http:
            update_feeds(http)

    def version(self) -> str:
        return startup_sbom_version

    def snapshot(self) -> dict[str, Any]:
        with self._http(offline=True) as http:
            feeds = feed_status(http)
        return {
            "feeds": feeds,
            "osv": "api.osv.dev queried live during each cold run; the measured run "
            "re-reads those responses from the cache (--offline)",
        }

    def scan(self, image: ImageSpec) -> ScanOutcome:
        out = self.workspace.out(image)
        archive = f"docker-archive:{self.workspace.archive(image)}"
        base = [sys.executable, "-m", "startup_sbom", "scan", archive, "-f", "json", "-q"]
        base += ["--platform", self.pins.platform]
        cold = HostProcess([*base, "-o", str(out / "ss-cold")], self._env).run(
            out / "startup-sbom-cold.log"
        )
        warm = HostProcess([*base, "--offline", "-o", str(out / "ss")], self._env).run(
            out / "startup-sbom.log"
        )
        report = Report.model_validate_json((out / "ss" / "report.json").read_bytes())
        packages, language = report_packages(report)
        return ScanOutcome(
            packages,
            language,
            report_findings(report, self.name),
            warm,
            cold_measurement=cold,
            report=report,
            notes=list(report.metadata.coverage.limitations),
        )
