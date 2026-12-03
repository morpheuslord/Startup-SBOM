"""SPDX 3.0.1 JSON-LD document with the Software, SimpleLicensing and Security profiles.

The inventory (OS, container, packages, ``contains`` / ``dependsOn`` edges, declared
licenses, suppliers) is shaped by :class:`~startup_sbom.report.spdx.SpdxInventory`,
the same code the SPDX 2.3 renderer uses.  On top of it the Security profile records
every vulnerability match with its CVSS, EPSS, KEV and SSVC assessments and one VEX
assessment, decided by the conservative logic of :func:`startup_sbom.report.openvex.assess`.

Nothing is invented: a property is written only when the scan observed it, and an
unknown value is left out (absence means "no assertion" in SPDX 3).
"""

from __future__ import annotations

import json
import re
from decimal import Decimal
from typing import Any

from startup_sbom.models import CVSSScore, Package, Report, Severity, Vulnerability
from startup_sbom.report.cyclonedx import DISTRO_SUPPLIERS, clean
from startup_sbom.report.native import (
    PROJECT_URL,
    RenderOptions,
    canonical,
    iso_z,
    parse_time,
    scan_uuid,
    threats_by_vuln,
    timestamp,
)
from startup_sbom.report.openvex import VexStatus, VexVerdict, assessments
from startup_sbom.report.spdx import (
    SAFE_URL,
    Licenses,
    SpdxInventory,
    one_line,
    source_info,
    spdx_id,
    supplier_name,
)

SPDX3_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
SPEC_VERSION = "3.0.1"
CREATION_INFO = "_:creationinfo"
PROFILES = ["core", "software", "simpleLicensing", "security"]
KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
#: Static analysis cannot prove an inventory or a dependency list complete (unmanaged
#: files, dropped alternatives), so contains / dependsOn edges say so explicitly.
NO_ASSERTION = "noAssertion"

#: Targets read from a running system: their SBOM is ``deployed``, every other one is
#: ``analyzed`` (built by inspecting an artifact after its build).
DEPLOYED_TARGETS = frozenset({"host", "container"})

_DIGEST = re.compile(r"^(sha256|sha512):([0-9a-f]{64}|[0-9a-f]{128})$")
_CVSS_CLASS = {
    "2.0": "security_CvssV2VulnAssessmentRelationship",
    "3.0": "security_CvssV3VulnAssessmentRelationship",
    "3.1": "security_CvssV3VulnAssessmentRelationship",
    "4.0": "security_CvssV4VulnAssessmentRelationship",
}
_VEX = {
    VexStatus.AFFECTED: ("security_VexAffectedVulnAssessmentRelationship", "affects"),
    VexStatus.NOT_AFFECTED: ("security_VexNotAffectedVulnAssessmentRelationship", "doesNotAffect"),
    VexStatus.FIXED: ("security_VexFixedVulnAssessmentRelationship", "fixedIn"),
    VexStatus.UNDER_INVESTIGATION: (
        "security_VexUnderInvestigationVulnAssessmentRelationship",
        "underInvestigationFor",
    ),
}
_SSVC = {"Act": "act", "Attend": "attend", "Track": "track", "Track*": "trackStar"}


def sbom_type(report: Report) -> str:
    """SPDX ``SbomType`` of the analysed target: ``deployed`` or ``analyzed``."""
    return "deployed" if report.metadata.target.kind in DEPLOYED_TARGETS else "analyzed"


def _camel(label: str) -> str:
    """OpenVEX ``snake_case`` label → SPDX ``camelCase`` enum value."""
    head, *rest = label.split("_")
    return head + "".join(w.capitalize() for w in rest)


def _decimal(value: float) -> str:
    """``xsd:decimal`` lexical form (a JSON float would be read back as a double)."""
    return format(Decimal(str(value)), "f")


def _time(value: str | None) -> str | None:
    parsed = parse_time(value)
    return iso_z(parsed) if parsed is not None else None


class Spdx3Builder:
    """Builds one SPDX 3.0.1 ``@graph``; each element gets a stable IRI in the namespace."""

    def __init__(self, report: Report, options: RenderOptions) -> None:
        self.report = canonical(report)
        self.options = options
        self.inventory = SpdxInventory.of(self.report)
        self.namespace = (
            f"{PROJECT_URL}/spdx3/{self.inventory.namespace_label}-{scan_uuid(report, 'spdx3')}"
        )
        self.licenses = Licenses()
        self._graph: dict[str, dict[str, Any]] = {}
        self.agent = self.iri("Agent", "startup-sbom")
        self.tool = self.iri("Tool", "startup-sbom")

    # ------------------------------------------------------------------ primitives
    def iri(self, kind: str, key: str) -> str:
        """Stable element IRI: ``<namespace>#SPDXRef-<kind>-<hash>``."""
        return f"{self.namespace}#{spdx_id(kind, key)}"

    def add(self, type_: str, spdx_id_: str, **props: Any) -> str:
        """Add an element once (first write wins) and return its IRI."""
        if spdx_id_ not in self._graph:
            body = {k: v for k, v in props.items() if v not in (None, "", [])}
            self._graph[spdx_id_] = {
                "type": type_,
                "spdxId": spdx_id_,
                "creationInfo": CREATION_INFO,
                **body,
            }
        return spdx_id_

    def relationship(self, key: str, source: str, kind: str, to: list[str], **props: Any) -> str:
        """A relationship (or assessment subclass via ``type_``) from ``source`` to ``to``."""
        type_ = props.pop("type_", "Relationship")
        return self.add(
            type_,
            self.iri(type_, f"{key}|{kind}"),
            **{"from": source, "relationshipType": kind, "to": to},
            **props,
        )

    def organization(self, name: str | None) -> str | None:
        """The ``Organization`` agent named ``name`` (``None`` when unknown)."""
        if not name:
            return None
        return self.add("Organization", self.iri("Organization", name), name=name)

    def license(self, text: str | None) -> str | None:
        """``LicenseExpression`` for a declared license string (custom texts kept verbatim)."""
        expression = self.licenses.declared(text)
        if expression == "NOASSERTION":
            return None
        props: dict[str, Any] = {"simplelicensing_licenseExpression": expression}
        extracted = self.licenses.extracted.get(expression)
        if extracted is not None:
            text_id = self.add(
                "simplelicensing_SimpleLicensingText",
                self.iri("LicenseText", expression),
                name=extracted["name"],
                simplelicensing_licenseText=extracted["extractedText"],
            )
            props["simplelicensing_customIdToUri"] = [
                {"type": "DictionaryEntry", "key": expression, "value": text_id}
            ]
        return self.add(
            "simplelicensing_LicenseExpression", self.iri("License", expression), **props
        )

    # ------------------------------------------------------------------ inventory
    def _creators(self) -> None:
        version = one_line(self.report.metadata.tool_version)
        self.add("SoftwareAgent", self.agent, name="startup-sbom")
        self.add(
            "Tool",
            self.tool,
            name=f"startup-sbom-{version}",
            externalRef=[
                {"type": "ExternalRef", "externalRefType": "vcs", "locator": [PROJECT_URL]}
            ],
        )

    def _root(self) -> str:
        """Add the OS (and container) packages; return the SBOM root element."""
        inv, os_info = self.inventory, self.report.os
        os_id = self.add(
            "software_Package",
            self.iri("OperatingSystem", inv.label),
            name=inv.os_name,
            software_packageVersion=inv.os_version,
            software_primaryPurpose="operatingSystem",
            description=clean(os_info.pretty_name) if os_info.pretty_name else None,
            suppliedBy=self.organization(DISTRO_SUPPLIERS.get(os_info.id)),
        )
        if inv.container_name is None:
            return os_id
        digest = _DIGEST.match(inv.container_version or "")
        verified = None
        if digest:
            verified = [
                {
                    "type": "Hash",
                    "algorithm": digest.group(1),
                    "hashValue": digest.group(2),
                    "comment": "OCI image digest",
                }
            ]
        container_id = self.add(
            "software_Package",
            self.iri("Container", inv.container_name),
            name=inv.container_name,
            software_packageVersion=inv.container_version,
            software_primaryPurpose="container",
            verifiedUsing=verified,
        )
        self.relationship(
            container_id, container_id, "contains", [os_id], completeness=NO_ASSERTION
        )
        return container_id

    def _package(self, pkg: Package, ref: str) -> str:
        purl = pkg.purl or (pkg.id if pkg.id.startswith("pkg:") else None)
        cpes = [
            {
                "type": "ExternalIdentifier",
                "externalIdentifierType": "cpe23" if cpe.startswith("cpe:2.3:") else "cpe22",
                "identifier": clean(cpe),
            }
            for cpe in pkg.cpes
        ]
        homepage = pkg.homepage.strip() if pkg.homepage else ""
        pid = self.add(
            "software_Package",
            self.iri("Package", ref),
            name=one_line(pkg.name) or "unknown",
            software_packageVersion=clean(pkg.version),
            software_packageUrl=purl,
            software_primaryPurpose="library",
            externalIdentifier=cpes,
            suppliedBy=self.organization(supplier_name(self.report, pkg)),
            summary=clean(pkg.summary) if pkg.summary else None,
            software_homePage=homepage if SAFE_URL.match(homepage) else None,
            software_sourceInfo=source_info(pkg),
            comment=one_line(f"arch: {pkg.arch}") if pkg.arch else None,
        )
        lic = self.license(pkg.license)
        if lic is not None:
            self.relationship(pid, pid, "hasDeclaredLicense", [lic])
        return pid

    def _inventory(self, os_root: str) -> dict[str, str]:
        """Add every package; return ``Package.id`` → element IRI of its first instance."""
        ids: dict[str, str] = {}
        contained = []
        for pkg, ref in self.inventory.packages:
            pid = self._package(pkg, ref)
            ids.setdefault(pkg.id, pid)
            contained.append(pid)
        if contained:
            self.relationship(os_root, os_root, "contains", contained, completeness=NO_ASSERTION)
        for ref, deps in self.inventory.depends:
            if deps:
                src = self.iri("Package", ref)
                targets = [self.iri("Package", d) for d in deps]
                self.relationship(src, src, "dependsOn", targets, completeness=NO_ASSERTION)
        return ids

    # ------------------------------------------------------------------ security
    def _vulnerability(self, v: Vulnerability) -> str:
        names = sorted({v.id, *v.aliases, *v.advisories} - {""})
        idents = [
            {
                "type": "ExternalIdentifier",
                "externalIdentifierType": "cve"
                if n.upper().startswith("CVE-")
                else "securityOther",
                "identifier": clean(n),
            }
            for n in names
        ]
        refs = [r.strip() for r in v.references if SAFE_URL.match(r.strip())]
        return self.add(
            "security_Vulnerability",
            self.iri("Vulnerability", v.id),
            name=clean(v.id),
            summary=clean(v.summary) if v.summary else None,
            externalIdentifier=idents,
            externalRef=[
                {"type": "ExternalRef", "externalRefType": "securityOther", "locator": refs}
            ]
            if refs
            else None,
            security_publishedTime=_time(v.published),
            security_modifiedTime=_time(v.modified),
        )

    def _cvss(self, key: str, vuln: str, target: str, c: CVSSScore) -> None:
        type_ = _CVSS_CLASS.get(c.version)
        if type_ is None or c.base_score is None or not c.vector:
            return  # no score or vector: nothing truthful to assert
        props: dict[str, Any] = {
            "type_": type_,
            "security_score": _decimal(c.base_score),
            "security_vectorString": clean(c.vector),
        }
        if c.version != "2.0":
            sev = c.severity
            if sev is Severity.UNKNOWN:
                sev = Severity.from_score(c.base_score)
            if sev is Severity.UNKNOWN:
                return
            props["security_severity"] = sev.value
        self.relationship(
            f"{key}|{c.version}|{c.vector}", vuln, "hasAssessmentFor", [target], **props
        )

    def _vex(self, key: str, vuln: str, target: str, verdict: VexVerdict) -> None:
        type_, kind = _VEX[verdict.status]
        supplier: str | None = self.agent
        if verdict.upstream:
            supplier = self.organization(DISTRO_SUPPLIERS.get(self.report.os.id))
        props: dict[str, Any] = {"type_": type_, "suppliedBy": supplier}
        if verdict.status is VexStatus.AFFECTED:
            props["security_actionStatement"] = verdict.action or "No action statement available."
            props["security_statusNotes"] = verdict.note
        elif verdict.status is VexStatus.NOT_AFFECTED:
            props["security_justificationType"] = (
                _camel(verdict.justification) if verdict.justification else None
            )
            props["security_impactStatement"] = verdict.note
        else:
            props["security_statusNotes"] = verdict.note
        self.relationship(key, vuln, kind, [target], **props)

    def _security(self, ids: dict[str, str], fallback: str) -> None:
        threats = threats_by_vuln(self.report)
        for v, verdict in assessments(self.report, self.options):
            vuln = self._vulnerability(v)
            target = ids.get(v.package, fallback)
            key = f"{v.id}|{v.package}"
            self.relationship(key, target, "hasAssociatedVulnerability", [vuln])
            self._vex(key, vuln, target, verdict)
            for c in v.cvss:
                self._cvss(key, vuln, target, c)
            if v.epss is not None and v.epss_percentile is not None:
                self.relationship(
                    key,
                    vuln,
                    "hasAssessmentFor",
                    [target],
                    type_="security_EpssVulnAssessmentRelationship",
                    security_probability=_decimal(v.epss),
                    security_percentile=_decimal(v.epss_percentile),
                )
            if v.kev is not None:
                self.relationship(
                    key,
                    vuln,
                    "hasAssessmentFor",
                    [target],
                    type_="security_ExploitCatalogVulnAssessmentRelationship",
                    security_catalogType="kev",
                    security_exploited=True,
                    security_locator=KEV_CATALOG,
                )
            ssvc = next((t.ssvc for t in threats.get((v.id, v.package), []) if t.ssvc), None)
            if ssvc is not None:
                self.relationship(
                    key,
                    vuln,
                    "hasAssessmentFor",
                    [target],
                    type_="security_SsvcVulnAssessmentRelationship",
                    security_decisionType=_SSVC[ssvc.decision.value],
                    suppliedBy=self.agent,
                )

    # ------------------------------------------------------------------ document
    def build(self) -> dict[str, Any]:
        """Assemble the JSON-LD document."""
        md = self.report.metadata
        self._creators()
        root = self._root()
        os_root = self.iri("OperatingSystem", self.inventory.label)
        ids = self._inventory(os_root)
        self._security(ids, os_root)
        sbom_id = self.iri("Sbom", md.scan_id)
        # rootElement already names the root; the explicit edge is what SPDX 2-style
        # consumers (sbomqs, for one) look for to find the primary component
        self.relationship(sbom_id, sbom_id, "describes", [root])

        members = list(self._graph)
        name = f"startup-sbom {self.inventory.label}"
        limitations = "; ".join(one_line(x) for x in md.coverage.limitations)
        comment = (
            f"Generated by static analysis of a {one_line(md.target.kind)} target "
            f"({sbom_type(self.report)} SBOM)."
        )
        if limitations:
            comment += f" Known coverage limits: {limitations}"
        sbom = self.add(
            "software_Sbom",
            sbom_id,
            name=name,
            software_sbomType=[sbom_type(self.report)],
            profileConformance=PROFILES,
            rootElement=[root],
            element=members,
            comment=comment,
        )
        data_license = self.add(
            "simplelicensing_LicenseExpression",
            self.iri("License", "CC0-1.0"),
            simplelicensing_licenseExpression="CC0-1.0",
        )
        self.add(
            "SpdxDocument",
            f"{self.namespace}#SPDXRef-DOCUMENT",
            name=name,
            profileConformance=PROFILES,
            dataLicense=data_license,
            rootElement=[sbom],
            element=[*members, sbom],
            comment=comment,
        )
        creation = {
            "type": "CreationInfo",
            "@id": CREATION_INFO,
            "specVersion": SPEC_VERSION,
            "created": iso_z(timestamp(self.report)),
            "createdBy": [self.agent],
            "createdUsing": [self.tool],
        }
        return {"@context": SPDX3_CONTEXT, "@graph": [creation, *self._graph.values()]}


def build_spdx3(report: Report, options: RenderOptions) -> dict[str, Any]:
    """Build the SPDX 3.0.1 JSON-LD document as a dict."""
    return Spdx3Builder(report, options).build()


def render_spdx3(report: Report, options: RenderOptions) -> str:
    """Render the SPDX 3.0.1 JSON-LD document."""
    return json.dumps(build_spdx3(report, options), indent=2, ensure_ascii=False) + "\n"
