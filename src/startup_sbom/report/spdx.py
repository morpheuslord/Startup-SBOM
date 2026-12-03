"""SPDX 2.3 JSON document (hand-written, validated against the official schema in tests).

SPDX is kept a pure inventory: the operating system (and container) plus every
package with purl/CPE external refs and ``CONTAINS`` / ``DEPENDS_ON`` relationships.
Services, threats and attack chains have no SPDX 2.3 equivalent.

:class:`SpdxInventory`, :class:`Licenses` and :func:`supplier_name` hold the shaping
that the SPDX 3.0.1 renderer (:mod:`startup_sbom.report.spdx3`) shares with this one.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from license_expression import get_spdx_licensing

from startup_sbom.models import Package, Report
from startup_sbom.report.cyclonedx import (
    DISTRO_SUPPLIERS,
    clean,
    dependency_index,
    package_instances,
    package_refs,
    resolve_depends,
)
from startup_sbom.report.native import (
    PROJECT_URL,
    RenderOptions,
    iso_z,
    scan_uuid,
    short_hash,
    timestamp,
)

_ID_CHARS = re.compile(r"[^A-Za-z0-9.-]+")
SAFE_URL = re.compile(r"^https?://[^\s\"<>\\^`{|}]+$")
_OS_ID = "SPDXRef-OperatingSystem"
_CONTAINER_ID = "SPDXRef-Container"
_OS_TYPES = ("deb", "rpm", "apk", "alpm")


def spdx_id(kind: str, key: str) -> str:
    """``SPDXRef-<kind>-<hash>``: matches ``SPDXRef-[A-Za-z0-9.-]+``, stable and unique."""
    return f"SPDXRef-{_ID_CHARS.sub('-', kind)}-{short_hash(key)}"


def one_line(text: str) -> str:
    """``text`` without control characters, on one line with single spaces."""
    return " ".join(clean(text).split())


class Licenses:
    """Classify declared license strings into SPDX expressions or ``LicenseRef-``s."""

    def __init__(self) -> None:
        self._licensing = get_spdx_licensing()
        self.extracted: dict[str, dict[str, str]] = {}

    def declared(self, text: str | None) -> str:
        if not text or not text.strip():
            return "NOASSERTION"
        raw = one_line(text)
        try:
            info = self._licensing.validate(raw)
        except Exception:  # noqa: BLE001 - the parser raises assorted errors on junk input
            info = None
        if info is not None and not info.errors and not info.invalid_symbols:
            normalized = info.normalized_expression or ""
            if normalized and "LicenseRef-" not in normalized:
                return str(normalized)
        stem = _ID_CHARS.sub("-", raw).strip("-")[:48] or "unknown"
        ref = f"LicenseRef-{stem}-{short_hash(raw, length=8)}"
        self.extracted[ref] = {
            "licenseId": ref,
            "name": raw[:256],
            "extractedText": f"Declared by package metadata as: {raw}",
        }
        return ref


def supplier_name(report: Report, pkg: Package) -> str | None:
    """Who supplied ``pkg``: its vendor, the distribution, else its maintainer (never invented)."""
    name = pkg.vendor
    if not name and pkg.type.value in _OS_TYPES:
        name = DISTRO_SUPPLIERS.get(report.os.id)
    if not name and pkg.maintainer:
        name = pkg.maintainer
    return one_line(name) if name and one_line(name) else None


@dataclass(frozen=True, slots=True)
class SpdxInventory:
    """The inventory both SPDX renderers describe: OS, optional container, packages, edges.

    ``packages`` holds every package instance with its unique ref (see
    :func:`package_instances`); ``depends`` maps the ref of each package's first
    instance to the refs its ``Depends:`` entries resolve to.
    """

    os_name: str
    os_version: str
    container_name: str | None
    container_version: str | None
    packages: list[tuple[Package, str]]
    depends: list[tuple[str, list[str]]]

    @property
    def label(self) -> str:
        """``debian-12`` style label used in document names."""
        return f"{self.os_name}-{self.os_version}" if self.os_version else self.os_name

    @property
    def namespace_label(self) -> str:
        """:attr:`label` reduced to characters that are safe inside a URI path."""
        return _ID_CHARS.sub("-", self.label)

    @classmethod
    def of(cls, report: Report) -> SpdxInventory:
        """Shape ``report`` into the inventory (deterministic order)."""
        container_name = container_version = None
        c = report.container
        if c is not None:
            container_name = (
                one_line(c.image or c.name or report.metadata.target.reference) or "container"
            )
            container_version = clean(c.image_digest) if c.image_digest else None
        instances = package_instances(report)
        first: dict[str, str] = {}
        by_id: dict[str, Package] = {}
        for pkg, ref in instances:
            first.setdefault(pkg.id, ref)
            by_id.setdefault(pkg.id, pkg)
        index = dependency_index(report, package_refs(report))
        depends = [
            (
                first[pid],
                [first[d] for d in sorted(resolve_depends(pkg, index, by_id)) if d in first],
            )
            for pid, pkg in by_id.items()
        ]
        return cls(
            os_name=one_line(report.os.id) or "unknown",
            os_version=one_line(report.os.version_id or ""),
            container_name=container_name,
            container_version=container_version,
            packages=instances,
            depends=depends,
        )


def _package(report: Report, pkg: Package, sid: str, licenses: Licenses) -> dict[str, Any]:
    supplier = supplier_name(report, pkg)
    entry: dict[str, Any] = {
        "SPDXID": sid,
        "name": one_line(pkg.name) or "unknown",
        "versionInfo": clean(pkg.version),
        "supplier": f"Organization: {supplier}" if supplier else "NOASSERTION",
        "primaryPackagePurpose": "LIBRARY",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": licenses.declared(pkg.license),
        "copyrightText": "NOASSERTION",
    }
    refs = []
    purl = pkg.purl or (pkg.id if pkg.id.startswith("pkg:") else None)
    if purl:
        refs.append(
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }
        )
    refs.extend(
        {
            "referenceCategory": "SECURITY",
            "referenceType": "cpe23Type" if cpe.startswith("cpe:2.3:") else "cpe22Type",
            "referenceLocator": clean(cpe),
        }
        for cpe in pkg.cpes
    )
    if refs:
        entry["externalRefs"] = refs
    if pkg.summary:
        entry["summary"] = clean(pkg.summary)
    if pkg.homepage and SAFE_URL.match(pkg.homepage.strip()):
        entry["homepage"] = pkg.homepage.strip()
    if pkg.source_name:
        entry["sourceInfo"] = source_info(pkg)
    if pkg.arch:
        entry["comment"] = one_line(f"arch: {pkg.arch}")
    return entry


def source_info(pkg: Package) -> str:
    """``built from source package <name> <version>`` (empty when there is no source)."""
    if not pkg.source_name:
        return ""
    return one_line(f"built from source package {pkg.source_name} {pkg.source_version or ''}")


def build_spdx(report: Report, options: RenderOptions) -> dict[str, Any]:
    """Build the SPDX 2.3 document as a dict."""
    del options
    o = report.os
    inv = SpdxInventory.of(report)
    licenses = Licenses()
    packages: list[dict[str, Any]] = []
    rels: list[dict[str, str]] = []

    os_pkg: dict[str, Any] = {
        "SPDXID": _OS_ID,
        "name": inv.os_name,
        "versionInfo": inv.os_version or "NOASSERTION",
        "primaryPackagePurpose": "OPERATING-SYSTEM",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
    }
    if o.pretty_name:
        os_pkg["description"] = clean(o.pretty_name)
    if o.id in DISTRO_SUPPLIERS:
        os_pkg["supplier"] = f"Organization: {DISTRO_SUPPLIERS[o.id]}"
    packages.append(os_pkg)

    root = _OS_ID
    if inv.container_name is not None:
        cont: dict[str, Any] = {
            "SPDXID": _CONTAINER_ID,
            "name": inv.container_name,
            "versionInfo": inv.container_version or "NOASSERTION",
            "primaryPackagePurpose": "CONTAINER",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        packages.append(cont)
        rels.append(
            {
                "spdxElementId": _CONTAINER_ID,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": _OS_ID,
            }
        )
        root = _CONTAINER_ID
    rels.append(
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root,
        }
    )

    for pkg, ref in inv.packages:
        sid = spdx_id("Package", ref)
        packages.append(_package(report, pkg, sid, licenses))
        rels.append(
            {"spdxElementId": _OS_ID, "relationshipType": "CONTAINS", "relatedSpdxElement": sid}
        )
    for ref, deps in inv.depends:
        rels.extend(
            {
                "spdxElementId": spdx_id("Package", ref),
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_id("Package", dep),
            }
            for dep in deps
        )

    unique_rels = {
        (r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]): r for r in rels
    }
    doc: dict[str, Any] = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"startup-sbom {inv.label}",
        "documentNamespace": (
            f"{PROJECT_URL}/spdx/{inv.namespace_label}-{scan_uuid(report, 'spdx')}"
        ),
        "creationInfo": {
            "created": iso_z(timestamp(report)),
            "creators": [f"Tool: startup-sbom-{one_line(report.metadata.tool_version)}"],
        },
        "packages": packages,
        "relationships": [unique_rels[k] for k in sorted(unique_rels)],
    }
    if licenses.extracted:
        doc["hasExtractedLicensingInfos"] = [
            licenses.extracted[k] for k in sorted(licenses.extracted)
        ]
    return doc


def render_spdx(report: Report, options: RenderOptions) -> str:
    """Render the SPDX 2.3 JSON document."""
    return json.dumps(build_spdx(report, options), indent=2, ensure_ascii=False) + "\n"
