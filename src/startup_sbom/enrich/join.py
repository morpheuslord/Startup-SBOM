"""Joining input SBOM components to the packages Startup-SBOM found.

Tools write the same package with different purls: Syft keeps a Debian epoch in the
version (``@1:9.2p1-2``) while Trivy moves it to an ``epoch`` qualifier, the
``distro`` qualifier is ``debian-12`` in one and ``debian-12.5`` in the other, and
derivatives use their own namespace.  :class:`PackageKey` reduces a purl to what
identifies the package (type, namespace, name, epoch-qualified version, arch) and
the join tries progressively looser keys:

1. ``purl``         type + namespace + name + version + arch
2. ``purl-noarch``  the same without arch, when at most one side names an arch
3. ``name-version-type``  without namespace (``pkg:deb/kali/x`` vs ``pkg:deb/debian/x``);
   also used for components without a purl whose package type a known tool property
   (``syft:package:type``, ``aquasecurity:trivy:PkgType``) gives
4. ``name-version`` for components with no type at all, only when exactly one
   scanned package has that name and version

The operating-system component is joined to the identified OS by name and version.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from cyclonedx.model.component import Component, ComponentType
from packageurl import PackageURL

from startup_sbom.models import OSInfo, Package, Report

#: Join methods, strongest first.
PURL = "purl"
PURL_NOARCH = "purl-noarch"
NAME_VERSION_TYPE = "name-version-type"
NAME_VERSION = "name-version"
OS = "os"

_EPOCH = re.compile(r"^(\d+):(.+)$")
_PYPI_SEP = re.compile(r"[-_.]+")
_ARCHLESS = frozenset({"", "all", "noarch", "any"})

#: Package types named by Syft / Trivy component properties → purl type.
_TOOL_TYPES = {
    # syft:package:type
    "deb": "deb",
    "rpm": "rpm",
    "apk": "apk",
    "alpm": "alpm",
    "python": "pypi",
    "npm": "npm",
    "go-module": "golang",
    "java-archive": "maven",
    "rust-crate": "cargo",
    "gem": "gem",
    # aquasecurity:trivy:PkgType
    "debian": "deb",
    "ubuntu": "deb",
    "alpine": "apk",
    "wolfi": "apk",
    "chainguard": "apk",
    "redhat": "rpm",
    "centos": "rpm",
    "rocky": "rpm",
    "alma": "rpm",
    "amazon": "rpm",
    "oracle": "rpm",
    "fedora": "rpm",
    "photon": "rpm",
    "suse": "rpm",
    "azurelinux": "rpm",
    "cbl-mariner": "rpm",
    "arch": "alpm",
    "python-pkg": "pypi",
    "pip": "pypi",
    "node-pkg": "npm",
    "jar": "maven",
    "pom": "maven",
    "gobinary": "golang",
    "gomod": "golang",
    "cargo": "cargo",
    "rustbinary": "cargo",
}
_TYPE_PROPS = ("syft:package:type", "aquasecurity:trivy:PkgType")


@dataclass(frozen=True, slots=True)
class PackageKey:
    """The identifying part of a package, normalised for cross-tool comparison."""

    type: str
    namespace: str
    name: str
    version: str
    arch: str

    @classmethod
    def from_purl(cls, purl: str | PackageURL | None) -> PackageKey | None:
        """Key of a purl; ``None`` when absent or unparseable."""
        if purl is None:
            return None
        if not isinstance(purl, PackageURL):
            try:
                purl = PackageURL.from_string(purl)
            except ValueError:
                return None
        quals = purl.qualifiers if isinstance(purl.qualifiers, dict) else {}
        return cls.build(
            purl.type,
            purl.name,
            purl.version or "",
            namespace=purl.namespace or "",
            arch=quals.get("arch", ""),
            epoch=quals.get("epoch", ""),
        )

    @classmethod
    def build(
        cls,
        ptype: str,
        name: str,
        version: str,
        *,
        namespace: str = "",
        arch: str | None = "",
        epoch: str | int | None = "",
    ) -> PackageKey:
        """Normalise the parts: case-folded names, the epoch folded into the version."""
        ptype = ptype.lower()
        name = name.casefold()
        if ptype == "pypi":
            name = _PYPI_SEP.sub("-", name)
        m = _EPOCH.match(version)
        if m:
            epoch, version = m.group(1), m.group(2)
        epoch = str(epoch or "").strip()
        if epoch and epoch != "0":
            version = f"{epoch}:{version}"
        arch = (arch or "").lower()
        return cls(ptype, namespace.casefold(), name, version, "" if arch in _ARCHLESS else arch)

    def tier(self, method: str) -> tuple[str, ...]:
        """The lookup key of this package for one join ``method``."""
        if method == PURL:
            return (self.type, self.namespace, self.name, self.version, self.arch)
        if method == PURL_NOARCH:
            return (self.type, self.namespace, self.name, self.version)
        if method == NAME_VERSION_TYPE:
            return (self.type, self.name, self.version)
        return (self.name, self.version)

    def arch_compatible(self, other: PackageKey) -> bool:
        """Arches agree, or at least one side does not name one."""
        return not self.arch or not other.arch or self.arch == other.arch


@dataclass(frozen=True, slots=True)
class Match:
    """One input component joined to a scanned package."""

    package: str  # Package.id
    method: str


@dataclass(slots=True)
class JoinSummary:
    """Counts of the join, as printed and stored in the enriched SBOM."""

    input_components: int = 0
    matched: int = 0
    only_in_input: int = 0
    only_in_input_files: int = 0
    only_in_scan: int = 0
    os_matched: bool = False
    by_method: dict[str, int] = field(default_factory=dict)

    def text(self) -> str:
        """``42 matched, 3 only in the input SBOM (1 file), 5 only in the scan``."""
        files = (
            f" ({self.only_in_input_files:,} file{'s' if self.only_in_input_files != 1 else ''})"
            if self.only_in_input_files
            else ""
        )
        return (
            f"{self.matched:,} matched, {self.only_in_input:,} only in the input SBOM{files}, "
            f"{self.only_in_scan:,} only in the scan"
        )


@dataclass(slots=True)
class JoinResult:
    """Which input component (by position in the walk) matched what."""

    matches: dict[int, Match] = field(default_factory=dict)
    os_components: set[int] = field(default_factory=set)
    only_in_scan: list[str] = field(default_factory=list)  # Package.id, sorted
    summary: JoinSummary = field(default_factory=JoinSummary)


class SbomJoin:
    """Index of a report's packages that input components are looked up in."""

    METHODS = (PURL, PURL_NOARCH, NAME_VERSION_TYPE)

    def __init__(self, report: Report) -> None:
        self.report = report
        self._keys: dict[str, PackageKey] = {}
        self._index: dict[str, dict[tuple[str, ...], list[str]]] = {
            m: {} for m in (*self.METHODS, NAME_VERSION)
        }
        for pkg in sorted(report.packages, key=lambda p: p.id):
            if pkg.id in self._keys:
                continue
            key = self.package_key(pkg)
            self._keys[pkg.id] = key
            for method, idx in self._index.items():
                idx.setdefault(key.tier(method), []).append(pkg.id)

    @staticmethod
    def package_key(pkg: Package) -> PackageKey:
        """Key of a scanned package (from its purl, else from its fields)."""
        key = PackageKey.from_purl(pkg.purl or pkg.id)
        if key is not None:
            return key
        return PackageKey.build(
            pkg.type.value, pkg.name, pkg.version, arch=pkg.arch, epoch=pkg.epoch
        )

    @staticmethod
    def component_key(comp: Component) -> PackageKey | None:
        """Key of an input component: its purl, else name + version + a tool-given type."""
        if comp.purl is not None:
            return PackageKey.from_purl(comp.purl)
        if not comp.name or not comp.version:
            return None
        ptype = ""
        for p in comp.properties:
            if p.name in _TYPE_PROPS and p.value:
                ptype = _TOOL_TYPES.get(p.value.strip().lower(), "")
                if ptype:
                    break
        return PackageKey.build(ptype, comp.name, comp.version)

    def lookup(self, key: PackageKey, *, has_purl: bool = True) -> Match | None:
        """The scanned package ``key`` names, trying the join methods in order.

        A key built without a purl (``has_purl=False``) only has name, version and type.
        """
        methods: Sequence[str] = ()
        if key.type:
            methods = self.METHODS if has_purl else (NAME_VERSION_TYPE,)
        for method in methods:
            found = [
                pid
                for pid in self._index[method].get(key.tier(method), [])
                if key.arch_compatible(self._keys[pid])
            ]
            if found:
                same = [pid for pid in found if self._keys[pid].arch == key.arch]
                return Match(package=(same or found)[0], method=method)
        if not key.type:
            found = self._index[NAME_VERSION].get(key.tier(NAME_VERSION), [])
            if len(found) == 1:
                return Match(package=found[0], method=NAME_VERSION)
        return None

    def match(self, components: Iterable[Component]) -> JoinResult:
        """Join ``components`` (input walk order) against the scanned packages."""
        result = JoinResult()
        summary = result.summary
        claimed: set[str] = set()
        for i, comp in enumerate(components):
            summary.input_components += 1
            if comp.type is ComponentType.OPERATING_SYSTEM and self.is_scanned_os(comp):
                result.os_components.add(i)
                summary.matched += 1
                summary.os_matched = True
                summary.by_method[OS] = summary.by_method.get(OS, 0) + 1
                continue
            key = None if comp.type is ComponentType.FILE else self.component_key(comp)
            found = self.lookup(key, has_purl=comp.purl is not None) if key else None
            if found is None:
                summary.only_in_input += 1
                if comp.type is ComponentType.FILE:
                    summary.only_in_input_files += 1
                continue
            result.matches[i] = found
            claimed.add(found.package)
            summary.matched += 1
            summary.by_method[found.method] = summary.by_method.get(found.method, 0) + 1
        result.only_in_scan = sorted(set(self._keys) - claimed)
        summary.only_in_scan = len(result.only_in_scan)
        return result

    def is_scanned_os(self, comp: Component) -> bool:
        """Whether ``comp`` names the identified OS (``debian 12`` matches ``12.5`` too)."""
        return os_matches(self.report.os, comp.name, comp.version)


def os_matches(os_info: OSInfo, name: str | None, version: str | None) -> bool:
    """Whether an OS called ``name`` / ``version`` is the identified ``os_info``."""
    if os_info.id in ("", "unknown") or not name or name.casefold() != os_info.id.casefold():
        return False
    if not version or not os_info.version_id:
        return True
    want, got = os_info.version_id.casefold(), version.casefold()
    return got == want or got.startswith(f"{want}.") or want.startswith(f"{got}.")
