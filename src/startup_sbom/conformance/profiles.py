"""The requirement catalogues: NTIA 2021, CISA 2026, BSI TR-03183-2 v2.1.0 and the EU CRA.

Every requirement cites its section in the primary source; ``Docs/compliance.md``
explains each one that a filesystem scan cannot meet.
"""

from __future__ import annotations

from dataclasses import dataclass

from startup_sbom.conformance.checks import (
    AllOf,
    Check,
    ComponentField,
    DocumentField,
    FormatAccepted,
    Level,
    Practice,
    Relaxed,
    VulnerabilitiesDocumented,
)


@dataclass(frozen=True, slots=True)
class Requirement:
    """One requirement of a source document and the check that tests it."""

    id: str
    title: str
    section: str
    level: Level
    check: Check


@dataclass(frozen=True, slots=True)
class Profile:
    """A conformance profile: its source document and requirement list."""

    id: str
    title: str
    source: str
    version: str
    published: str
    url: str
    requirements: tuple[Requirement, ...]


# --------------------------------------------------------------------------- shared reasons
AUTHOR = (
    "the SBOM author is whoever runs the scan; a scan cannot know them and Startup-SBOM "
    "never invents one, so add the author when you publish the SBOM"
)
SIGNATURE = (
    "a signature must come from the SBOM author's key after the scan; sign the file "
    "you publish (detached signature or attestation)"
)
ARCHIVE_HASH = (
    "an installed package's original archive is not on disk, so its hash cannot be "
    "computed; per-file digests are not a component hash"
)
NO_SOURCE_URI = "the scanned package metadata records no source repository or download URI"
PROCESS = "a duty of the SBOM author's process, not visible in one SBOM document"
MANUFACTURER = "an obligation of the manufacturer, not a property of an SBOM document"
COMPLETENESS = (
    "the SBOM does not state whether its dependency lists are complete "
    "(CycloneDX compositions, SPDX 3 Relationship.completeness)"
)

SBOM_FORMATS = {"CycloneDX": None, "SPDX": None}
REACHABLE = ComponentField("reachable", "a dependency path from the SBOM's root component")
IDENTIFIERS = ComponentField("identifiers", "a purl, CPE or SWID identifier")
NAME = ComponentField("name", "a name")


def _req(id_: str, title: str, section: str, level: Level, check: Check) -> Requirement:
    return Requirement(id_, title, section, level, check)


M, S, MAY = Level.MUST, Level.SHOULD, Level.MAY

NTIA = Profile(
    id="ntia",
    title="NTIA minimum elements",
    source="The Minimum Elements For a Software Bill of Materials (SBOM)",
    version="2021",
    published="2021-07-12",
    url="https://www.ntia.doc.gov/files/ntia/publications/sbom_minimum_elements_report.pdf",
    requirements=(
        _req(
            "NTIA-DF-1",
            "Supplier name",
            "IV, Data Fields",
            M,
            ComponentField("supplier", "a supplier name"),
        ),
        _req("NTIA-DF-2", "Component name", "IV, Data Fields", M, NAME),
        _req(
            "NTIA-DF-3",
            "Version of the component",
            "IV, Data Fields",
            M,
            ComponentField("version", "a version"),
        ),
        _req("NTIA-DF-4", "Other unique identifiers", "IV, Data Fields", M, IDENTIFIERS),
        _req("NTIA-DF-5", "Dependency relationship", "IV, Data Fields", M, REACHABLE),
        # NTIA allows the author to be "some third party analysis tool" (p. 10).
        _req(
            "NTIA-DF-6",
            "Author of SBOM data",
            "IV, Data Fields",
            M,
            DocumentField("tool_names", "author (generating tool)"),
        ),
        _req(
            "NTIA-DF-7", "Timestamp", "IV, Data Fields", M, DocumentField("timestamp", "timestamp")
        ),
        _req(
            "NTIA-AS-1",
            "Automation support (SPDX, CycloneDX or SWID)",
            "IV, Automation Support",
            M,
            FormatAccepted(SBOM_FORMATS),
        ),
        _req(
            "NTIA-PP-1",
            "Frequency: a new SBOM for every build or release",
            "IV, Practices and Processes",
            M,
            Practice(PROCESS),
        ),
        _req(
            "NTIA-PP-2",
            "Depth: at least all top-level dependencies",
            "IV, Practices and Processes",
            M,
            REACHABLE,
        ),
        _req(
            "NTIA-PP-3",
            "Known unknowns are stated explicitly",
            "IV, Practices and Processes",
            M,
            DocumentField("completeness_declared", "dependency completeness statement"),
        ),
        _req(
            "NTIA-PP-4",
            "Distribution and delivery",
            "IV, Practices and Processes",
            S,
            Practice(PROCESS),
        ),
        _req(
            "NTIA-PP-5",
            "Access control terms are specified",
            "IV, Practices and Processes",
            M,
            Practice(PROCESS),
        ),
        _req(
            "NTIA-PP-6",
            "Accommodation of mistakes",
            "IV, Practices and Processes",
            S,
            Practice(PROCESS),
        ),
    ),
)

CISA = Profile(
    id="cisa",
    title="CISA minimum elements",
    source="2026 Minimum Elements for a Software Bill of Materials (SBOM)",
    version="2026 (v2.1)",
    published="2026-07-29",
    url="https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom",
    requirements=(
        _req(
            "CISA-M1",
            "SBOM Author",
            "SBOM Metadata",
            M,
            Relaxed(DocumentField("authors", "SBOM author"), AUTHOR),
        ),
        _req(
            "CISA-M2",
            "SBOM Author Signature",
            "SBOM Metadata",
            M,
            Relaxed(DocumentField("signed", "inline signature"), SIGNATURE),
        ),
        _req("CISA-M3", "SBOM Data Format Name", "SBOM Metadata", M, FormatAccepted(SBOM_FORMATS)),
        _req(
            "CISA-M4", "SBOM Data Format Version", "SBOM Metadata", M, FormatAccepted(SBOM_FORMATS)
        ),
        _req(
            "CISA-M5",
            "SBOM Generation Context",
            "SBOM Metadata",
            M,
            DocumentField("generation_context", "generation context"),
        ),
        _req(
            "CISA-M6", "SBOM Timestamp", "SBOM Metadata", M, DocumentField("timestamp", "timestamp")
        ),
        _req(
            "CISA-M7",
            "SBOM Tool Name",
            "SBOM Metadata",
            M,
            DocumentField("tool_names", "tool name"),
        ),
        _req(
            "CISA-M8",
            "SBOM Tool Version",
            "SBOM Metadata",
            M,
            DocumentField("tool_versions", "tool version"),
        ),
        _req(
            "CISA-M9",
            "SBOM Version",
            "SBOM Metadata",
            M,
            DocumentField("sbom_version", "document version"),
        ),
        _req(
            "CISA-C1",
            "Component Producer",
            "Component Data",
            M,
            # the entity that created the component, not the one that distributes it
            ComponentField("producer", "a producer", allow_unknown=True),
        ),
        _req("CISA-C2", "Component Dependency Relationship", "Component Data", M, REACHABLE),
        _req(
            "CISA-C3",
            "Component Hash Value",
            "Component Data",
            M,
            Relaxed(ComponentField("hashes", "a hash", allow_unknown=True), ARCHIVE_HASH),
        ),
        _req(
            "CISA-C4",
            "Component Hash Algorithm",
            "Component Data",
            M,
            Relaxed(ComponentField("hashes", "a hash", allow_unknown=True), ARCHIVE_HASH),
        ),
        _req("CISA-C5", "Component Identifiers", "Component Data", M, IDENTIFIERS),
        _req(
            "CISA-C6",
            "Component License",
            "Component Data",
            M,
            ComponentField("licenses", "a licence", allow_unknown=True),
        ),
        _req("CISA-C7", "Component Name", "Component Data", M, NAME),
        _req(
            "CISA-C8",
            "Component Version",
            "Component Data",
            M,
            ComponentField("version", "a version", allow_unknown=True),
        ),
        _req("CISA-P1", "Accommodation of updates to SBOM data", "Practices", S, Practice(PROCESS)),
        _req("CISA-P2", "Coverage", "Practices", S, REACHABLE),
        _req("CISA-P3", "Distribution and delivery", "Practices", S, Practice(PROCESS)),
        _req(
            "CISA-P4",
            "Explicitly identifying unknown information",
            "Practices",
            S,
            DocumentField("completeness_declared", "dependency completeness statement"),
        ),
        _req("CISA-P5", "Frequency", "Practices", S, Practice(PROCESS)),
        _req(
            "CISA-P6",
            "Machine-processable data (SPDX or CycloneDX)",
            "Practices",
            S,
            FormatAccepted(SBOM_FORMATS),
        ),
    ),
)

BSI = Profile(
    id="bsi-tr-03183",
    title="BSI TR-03183-2",
    source=(
        "BSI TR-03183: Cyber Resilience Requirements for Manufacturers and Products, "
        "Part 2: Software Bill of Materials (SBOM)"
    ),
    version="2.1.0",
    published="2025-08-20",
    url=(
        "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/"
        "TR03183/BSI-TR-03183-2_v2_1_0.pdf"
    ),
    requirements=(
        _req(
            "BSI-F1",
            "Format: CycloneDX 1.6+ or SPDX 3.0.1+, JSON or XML",
            "4",
            M,
            FormatAccepted({"CycloneDX": "1.6", "SPDX": "3.0.1"}),
        ),
        _req(
            "BSI-S1",
            "Creator of the SBOM (email or URL)",
            "5.2.1, Table 2",
            M,
            Relaxed(DocumentField("author_contact", "SBOM creator contact"), AUTHOR),
        ),
        _req("BSI-S2", "Timestamp", "5.2.1, Table 2", M, DocumentField("timestamp", "timestamp")),
        _req(
            "BSI-C1",
            "Component creator (email or URL)",
            "5.2.2, Table 3",
            M,
            ComponentField("creator_contact", "a creator email or URL"),
        ),
        _req("BSI-C2", "Component name", "5.2.2, Table 3", M, NAME),
        _req(
            "BSI-C3",
            "Component version",
            "5.2.2, Table 3",
            M,
            ComponentField("version", "a version"),
        ),
        _req(
            "BSI-C4",
            "Filename of the component",
            "5.2.2, Table 3",
            M,
            Relaxed(
                ComponentField("property:bsi:component:filename", "a file name"),
                "an installed package is many files; the name of the archive it was "
                "installed from is not recorded on disk",
            ),
        ),
        _req(
            "BSI-C5",
            "Dependencies, with their completeness indicated",
            "5.1; 5.2.2",
            M,
            AllOf(REACHABLE, DocumentField("completeness_declared", "completeness statement")),
        ),
        _req(
            "BSI-C6",
            "Distribution licences",
            "5.2.2, Table 3; 6.1",
            M,
            Relaxed(
                ComponentField("concluded_licenses", "a concluded licence"),
                "the distribution (concluded) licence is a legal finding of the SBOM "
                "creator; a scan only reports the licences package metadata declares",
            ),
        ),
        _req(
            "BSI-C7",
            "SHA-512 hash of the deployable component",
            "5.2.2, Table 3",
            M,
            Relaxed(ComponentField("sha512", "a SHA-512 hash"), ARCHIVE_HASH),
        ),
        _req(
            "BSI-C8",
            "Executable property",
            "5.2.2, Table 3",
            M,
            ComponentField("property:bsi:component:executable", "the executable property"),
        ),
        _req(
            "BSI-C9",
            "Archive property",
            "5.2.2, Table 3",
            M,
            ComponentField("property:bsi:component:archive", "the archive property"),
        ),
        _req(
            "BSI-C10",
            "Structured property",
            "5.2.2, Table 3",
            M,
            ComponentField("property:bsi:component:structured", "the structured property"),
        ),
        _req(
            "BSI-SA1",
            "SBOM-URI (if it exists)",
            "5.2.3, Table 4",
            M,
            DocumentField("sbom_uri", "SBOM URI"),
        ),
        _req(
            "BSI-CA1",
            "Source code URI (if it exists)",
            "5.2.4, Table 5",
            M,
            Relaxed(ComponentField("source_uri", "a source code URI"), NO_SOURCE_URI),
        ),
        _req(
            "BSI-CA2",
            "URI of the deployable form (if it exists)",
            "5.2.4, Table 5",
            M,
            Relaxed(ComponentField("deploy_uri", "a download URI"), NO_SOURCE_URI),
        ),
        _req(
            "BSI-CA3", "Other unique identifiers (if they exist)", "5.2.4, Table 5", M, IDENTIFIERS
        ),
        _req(
            "BSI-CA4",
            "Original licences (if they exist)",
            "5.2.4, Table 5",
            M,
            Relaxed(
                ComponentField("declared_licenses", "a declared licence"),
                "only licences that package metadata declares exist for a scan",
            ),
        ),
        _req(
            "BSI-L1",
            "Licences named by SPDX identifiers or expressions",
            "6.1",
            M,
            ComponentField("licenses_spdx", "SPDX licence identifiers"),
        ),
        _req(
            "BSI-CO1",
            "Effective licence (optional)",
            "5.2.5, Table 6",
            MAY,
            Relaxed(
                ComponentField("property:bsi:component:effectiveLicense", "an effective licence"),
                "optional; set by the SBOM creator, not derivable from a scan",
            ),
        ),
        _req(
            "BSI-CO2",
            "Hash of the source code (optional)",
            "5.2.5, Table 6",
            MAY,
            Practice("optional; the source code is not part of an installed system"),
        ),
        _req(
            "BSI-CO3",
            "URL of the security.txt (optional)",
            "5.2.5, Table 6",
            MAY,
            Practice("optional; not recorded in package metadata"),
        ),
    ),
)

CRA = Profile(
    id="cra",
    title="EU Cyber Resilience Act",
    source="Regulation (EU) 2024/2847 (Cyber Resilience Act)",
    version="2024/2847",
    published="2024-11-20",
    url="https://eur-lex.europa.eu/eli/reg/2024/2847/oj",
    requirements=(
        _req(
            "CRA-I.II.1-a",
            "SBOM in a commonly used, machine-readable format",
            "Annex I, Part II, point (1)",
            M,
            FormatAccepted(SBOM_FORMATS),
        ),
        _req(
            "CRA-I.II.1-b",
            "Covers at least the top-level dependencies",
            "Annex I, Part II, point (1)",
            M,
            REACHABLE,
        ),
        _req(
            "CRA-I.II.1-c",
            "Components identified (name and identifier)",
            "Annex I, Part II, point (1)",
            M,
            AllOf(NAME, IDENTIFIERS),
        ),
        _req(
            "CRA-I.II.1-d",
            "Vulnerabilities identified and documented",
            "Annex I, Part II, point (1)",
            M,
            VulnerabilitiesDocumented(),
        ),
        _req(
            "CRA-II.9",
            "Users told where the SBOM can be accessed (if provided)",
            "Annex II, point (9)",
            M,
            Practice(MANUFACTURER),
        ),
        _req(
            "CRA-VII.2b",
            "SBOM kept in the technical documentation",
            "Annex VII, point (2)(b)",
            M,
            Practice(MANUFACTURER),
        ),
        _req(
            "CRA-VII.8",
            "SBOM given to market surveillance authorities on request",
            "Annex VII, point (8)",
            M,
            Practice(MANUFACTURER),
        ),
        _req(
            "CRA-13.24",
            "Format and elements set by Commission implementing act",
            "Article 13(24)",
            M,
            Practice(
                "depends on an implementing act under Article 13(24); "
                "BSI TR-03183-2 is the most concrete reference meanwhile"
            ),
        ),
    ),
)

PROFILES: dict[str, Profile] = {p.id: p for p in (NTIA, CISA, BSI, CRA)}
