"""Read a rendered SBOM (CycloneDX, SPDX 3.0.1 or SPDX 2.3) into format-neutral facts.

Conformance is judged on the document Startup-SBOM actually wrote, not on the
native report, so a field only counts when it is really in the output.  Each
reader also names, for every fact, the field path it reads in that format, so a
requirement can say exactly where it looked.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections import deque
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar

_HASH_NAME = re.compile(r"[^a-z0-9]")
_TOOL_VERSION = re.compile(r"^(?P<name>.+?)-(?P<version>\d[\w.+~:-]*)$")
_EMAIL_IN_PARENS = re.compile(r"\(\s*[^()\s]+@[^()\s]+\s*\)")
_SPDX2_NONE = ("NOASSERTION", "NONE")


def hash_name(alg: str) -> str:
    """``SHA-512`` / ``sha512`` / ``SHA512`` → ``sha512``."""
    return _HASH_NAME.sub("", alg.lower())


@dataclass(slots=True)
class ComponentFacts:
    """What one SBOM component carries.  ``unknown`` lists facts explicitly marked unknown."""

    label: str
    name: str | None = None
    version: str | None = None
    supplier: str | None = None
    producer: str | None = None  # who created the component (not who distributes it)
    creator_contact: bool = False
    identifiers: list[str] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    declared_licenses: list[str] = field(default_factory=list)
    concluded_licenses: list[str] = field(default_factory=list)
    licenses_spdx: bool = True
    properties: dict[str, str] = field(default_factory=dict)
    source_uri: bool = False
    deploy_uri: bool = False
    reachable: bool = False
    unknown: set[str] = field(default_factory=set)

    @property
    def licenses(self) -> list[str]:
        """Declared and concluded licences together."""
        return [*self.declared_licenses, *self.concluded_licenses]

    @property
    def sha512(self) -> bool:
        """Whether a SHA-512 digest is recorded."""
        return "sha512" in self.hashes

    def has(self, key: str) -> bool:
        """Whether fact ``key`` (``property:<name>`` for a named property) has a value."""
        if key.startswith("property:"):
            return bool(self.properties.get(key.removeprefix("property:")))
        return bool(getattr(self, key))


@dataclass(slots=True)
class SbomFacts:
    """What one SBOM document carries, plus the field paths it was read from."""

    format_name: str
    format_version: str
    paths: Mapping[str, str]
    authors: list[str] = field(default_factory=list)
    author_contact: bool = False
    tools: list[tuple[str, str | None]] = field(default_factory=list)
    timestamp: str | None = None
    sbom_version: str | None = None
    sbom_uri: str | None = None
    generation_context: list[str] = field(default_factory=list)
    signed: bool = False
    completeness_declared: bool = False
    vulnerabilities: int | None = None  # None: the format cannot carry vulnerabilities
    components: list[ComponentFacts] = field(default_factory=list)

    @property
    def label(self) -> str:
        """``CycloneDX 1.6`` / ``SPDX 3.0.1``."""
        return f"{self.format_name} {self.format_version}"

    @property
    def tool_names(self) -> list[str]:
        """Names of the generating tools."""
        return [n for n, _ in self.tools if n]

    @property
    def tool_versions(self) -> list[str]:
        """Versions of the generating tools (where the format records one)."""
        return [v for _, v in self.tools if v]

    def path(self, key: str) -> str:
        """Field path of fact ``key`` in this format."""
        if key.startswith("property:"):
            return self.paths["property"].format(name=key.removeprefix("property:"))
        return self.paths.get(key, key)


def reachable(roots: Iterable[str], edges: Mapping[str, Iterable[str]]) -> set[str]:
    """Every node reachable from ``roots`` (roots included) along ``edges``."""
    seen = set(roots)
    queue = deque(seen)
    while queue:
        for nxt in edges.get(queue.popleft(), ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


def _dicts(value: object) -> Iterator[dict[str, Any]]:
    """The dict items of ``value`` when it is a list (anything else yields nothing)."""
    if isinstance(value, list):
        yield from (v for v in value if isinstance(v, dict))


def _str(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


class SbomReader(ABC):
    """Reads one SBOM format into :class:`SbomFacts`."""

    format_name: ClassVar[str]
    PATHS: ClassVar[dict[str, str]]

    @abstractmethod
    def read(self, doc: Mapping[str, Any]) -> SbomFacts:
        """Extract the facts of ``doc``."""


class CycloneDxReader(SbomReader):
    """CycloneDX 1.5 / 1.6 / 1.7 JSON."""

    format_name = "CycloneDX"
    PATHS: ClassVar[dict[str, str]] = {
        "format": "bomFormat, specVersion",
        "authors": "metadata.authors[].name | metadata.manufacturer.name",
        "author_contact": "metadata.manufacturer.url | metadata.manufacturer.contact[].email",
        "tool_names": "metadata.tools.components[].name",
        "tool_versions": "metadata.tools.components[].version",
        "timestamp": "metadata.timestamp",
        "sbom_version": "version",
        "sbom_uri": "serialNumber",
        "generation_context": "metadata.lifecycles[].phase",
        "signed": "signature",
        "completeness_declared": "compositions[].aggregate",
        "vulnerabilities": "vulnerabilities[]",
        "name": "components[].name",
        "version": "components[].version",
        "supplier": "components[].supplier.name",
        "producer": "components[].manufacturer.name | .authors[].name",
        "creator_contact": "components[].manufacturer.url | .manufacturer.contact[].email",
        "identifiers": "components[].purl | .cpe | .swid.tagId",
        "hashes": "components[].hashes[]",
        "sha512": "components[].externalReferences[type=distribution].hashes[alg=SHA-512]",
        "licenses": "components[].licenses[]",
        "declared_licenses": "components[].licenses[acknowledgement=declared]",
        "concluded_licenses": "components[].licenses[acknowledgement=concluded]",
        "licenses_spdx": "components[].licenses[].license.id | .expression",
        "source_uri": "components[].externalReferences[type=source-distribution|vcs]",
        "deploy_uri": "components[].externalReferences[type=distribution]",
        "reachable": "dependencies[] (from metadata.component)",
        "property": "components[].properties[name={name}]",
    }

    def read(self, doc: Mapping[str, Any]) -> SbomFacts:
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        assert isinstance(meta, dict)  # noqa: S101 - narrowed above
        facts = SbomFacts(
            format_name=self.format_name,
            format_version=str(doc.get("specVersion") or "unknown"),
            paths=self.PATHS,
            timestamp=_str(meta.get("timestamp")),
            sbom_version=str(doc["version"]) if isinstance(doc.get("version"), int) else None,
            sbom_uri=_str(doc.get("serialNumber")),
            signed=isinstance(doc.get("signature"), dict),
            completeness_declared=any(
                _str(c.get("aggregate")) for c in _dicts(doc.get("compositions"))
            ),
            vulnerabilities=len(list(_dicts(doc.get("vulnerabilities")))),
        )
        facts.authors = [n for a in _dicts(meta.get("authors")) if (n := _str(a.get("name")))]
        manufacturer = meta.get("manufacturer")
        if isinstance(manufacturer, dict):
            if name := _str(manufacturer.get("name")):
                facts.authors.append(name)
            facts.author_contact = self._contact(manufacturer)
        tools = meta.get("tools")
        tool_entries = tools.get("components", []) if isinstance(tools, dict) else tools
        facts.tools = [
            (n, _str(t.get("version"))) for t in _dicts(tool_entries) if (n := _str(t.get("name")))
        ]
        facts.generation_context = [
            p
            for lc in _dicts(meta.get("lifecycles"))
            if (p := _str(lc.get("phase") or lc.get("name")))
        ]
        root = meta.get("component") if isinstance(meta.get("component"), dict) else None
        components = [root] if root else []
        components += list(self._walk(doc.get("components")))
        edges = {
            str(d.get("ref")): [str(x) for x in d.get("dependsOn", []) if isinstance(x, str)]
            for d in _dicts(doc.get("dependencies"))
        }
        roots = [str(root.get("bom-ref"))] if root and root.get("bom-ref") else []
        linked = reachable(roots, edges)
        facts.components = [self._component(c, linked) for c in components]
        return facts

    def _walk(self, items: object) -> Iterator[dict[str, Any]]:
        for c in _dicts(items):
            yield c
            yield from self._walk(c.get("components"))

    @staticmethod
    def _contact(entity: Mapping[str, Any]) -> bool:
        urls = entity.get("url")
        if any(_str(u) for u in (urls if isinstance(urls, list) else [urls])):
            return True
        return any(_str(c.get("email")) for c in _dicts(entity.get("contact")))

    def _component(self, c: Mapping[str, Any], linked: set[str]) -> ComponentFacts:
        name = _str(c.get("name"))
        out = ComponentFacts(
            label=name or str(c.get("bom-ref") or "?"),
            name=name,
            version=_str(c.get("version")),
            supplier=_str((c.get("supplier") or {}).get("name"))
            if isinstance(c.get("supplier"), dict)
            else None,
            reachable=str(c.get("bom-ref")) in linked,
        )
        manufacturer = c.get("manufacturer")
        if isinstance(manufacturer, dict):
            out.creator_contact = self._contact(manufacturer)
            out.producer = _str(manufacturer.get("name"))
        out.producer = out.producer or next(
            (n for a in _dicts(c.get("authors")) if (n := _str(a.get("name")))), None
        )
        swid = c.get("swid") if isinstance(c.get("swid"), dict) else {}
        assert isinstance(swid, dict)  # noqa: S101 - narrowed above
        out.identifiers = [
            v for v in (_str(c.get("purl")), _str(c.get("cpe")), _str(swid.get("tagId"))) if v
        ]
        hashes = list(_dicts(c.get("hashes")))
        for ref in _dicts(c.get("externalReferences")):
            kind = ref.get("type")
            if kind in ("source-distribution", "vcs") and _str(ref.get("url")):
                out.source_uri = True
            if kind == "distribution":
                out.deploy_uri = out.deploy_uri or bool(_str(ref.get("url")))
                hashes += list(_dicts(ref.get("hashes")))
        out.hashes = {
            hash_name(str(h.get("alg"))): str(h.get("content"))
            for h in hashes
            if _str(h.get("alg")) and _str(h.get("content"))
        }
        for entry in _dicts(c.get("licenses")):
            lic = entry.get("license") if isinstance(entry.get("license"), dict) else None
            text = _str(entry.get("expression"))
            ack = entry.get("acknowledgement")
            if lic is not None:
                text = _str(lic.get("id")) or _str(lic.get("name"))
                ack = lic.get("acknowledgement", ack)
                if not _str(lic.get("id")):
                    out.licenses_spdx = False
            if text:
                target = out.concluded_licenses if ack == "concluded" else out.declared_licenses
                target.append(text)
        out.properties = {
            str(p["name"]): str(p.get("value", ""))
            for p in _dicts(c.get("properties"))
            if _str(p.get("name"))
        }
        return out


class Spdx3Reader(SbomReader):
    """SPDX 3.0.1 JSON-LD."""

    format_name = "SPDX"
    PATHS: ClassVar[dict[str, str]] = {
        "format": "@context (spdx.org/rdf/<version>)",
        "authors": "CreationInfo.createdBy → Person | Organization",
        "author_contact": "CreationInfo.createdBy → Agent.externalIdentifier[email|urlScheme]",
        "tool_names": "CreationInfo.createdUsing → Tool.name",
        "tool_versions": 'CreationInfo.createdUsing → Tool.name ("<name>-<version>")',
        "timestamp": "CreationInfo.created",
        "sbom_version": "(SPDX 3.0.1 has no document version field)",
        "sbom_uri": "SpdxDocument.spdxId",
        "generation_context": "software_Sbom.software_sbomType",
        "signed": "(no inline signature in SPDX 3.0.1)",
        "completeness_declared": "Relationship.completeness",
        "vulnerabilities": "security_Vulnerability",
        "name": "software_Package.name",
        "version": "software_Package.software_packageVersion",
        "supplier": "software_Package.suppliedBy",
        "producer": "software_Package.originatedBy",
        "creator_contact": "software_Package.originatedBy → Agent.externalIdentifier[email]",
        "identifiers": "software_Package.software_packageUrl | .externalIdentifier[cpe23|cpe22|…]",
        "hashes": "software_Package.verifiedUsing[Hash]",
        "sha512": "software_File.verifiedUsing[Hash algorithm=sha512] (hasDistributionArtifact)",
        "licenses": "Relationship hasDeclaredLicense | hasConcludedLicense",
        "declared_licenses": "Relationship hasDeclaredLicense",
        "concluded_licenses": "Relationship hasConcludedLicense",
        "licenses_spdx": "simplelicensing_LicenseExpression.simplelicensing_licenseExpression",
        "source_uri": "software_Package.externalRef[sourceArtifact|vcs]",
        "deploy_uri": "software_Package.software_downloadLocation",
        "reachable": "Relationship contains | dependsOn (from software_Sbom.rootElement)",
        "property": "(no SPDX 3 field read for {name})",
    }
    _ID_TYPES = frozenset({"cpe22", "cpe23", "packageUrl", "swid", "swhid", "gitoid"})

    def read(self, doc: Mapping[str, Any]) -> SbomFacts:
        context = str(doc.get("@context") or "")
        version = re.search(r"/rdf/([\d.]+)/", context)
        graph = list(_dicts(doc.get("@graph")))
        by_id = {str(e["spdxId"]): e for e in graph if isinstance(e.get("spdxId"), str)}
        creation = next((e for e in graph if e.get("type") == "CreationInfo"), {})
        facts = SbomFacts(
            format_name=self.format_name,
            format_version=version.group(1) if version else "unknown",
            paths=self.PATHS,
            timestamp=_str(creation.get("created")),
            vulnerabilities=sum(1 for e in graph if e.get("type") == "security_Vulnerability"),
        )
        for agent_id in creation.get("createdBy", []) or []:
            agent = by_id.get(str(agent_id), {})
            if agent.get("type") in ("Person", "Organization") and _str(agent.get("name")):
                facts.authors.append(str(agent["name"]))
                facts.author_contact = facts.author_contact or self._contact(agent)
        for tool_id in creation.get("createdUsing", []) or []:
            name = _str(by_id.get(str(tool_id), {}).get("name"))
            if name:
                m = _TOOL_VERSION.match(name)
                facts.tools.append((m["name"], m["version"]) if m else (name, None))
        sbom = next((e for e in graph if e.get("type") == "software_Sbom"), {})
        facts.generation_context = [str(t) for t in sbom.get("software_sbomType", []) or []]
        document = next((e for e in graph if e.get("type") == "SpdxDocument"), {})
        facts.sbom_uri = _str(document.get("spdxId"))
        rels = [e for e in graph if "from" in e and "relationshipType" in e]
        facts.completeness_declared = any(_str(r.get("completeness")) for r in rels)
        edges: dict[str, list[str]] = {}
        declared: dict[str, list[str]] = {}
        concluded: dict[str, list[str]] = {}
        for r in rels:
            src, kind, to = str(r["from"]), r["relationshipType"], [str(t) for t in r.get("to", [])]
            if kind in ("contains", "dependsOn"):
                edges.setdefault(src, []).extend(to)
            elif kind in ("hasDeclaredLicense", "hasConcludedLicense"):
                target = declared if kind == "hasDeclaredLicense" else concluded
                target.setdefault(src, []).extend(
                    str(by_id.get(t, {}).get("simplelicensing_licenseExpression") or "") for t in to
                )
        linked = reachable([str(x) for x in sbom.get("rootElement", []) or []], edges)
        for e in graph:
            if e.get("type") != "software_Package":
                continue
            sid = str(e.get("spdxId"))
            supplier = by_id.get(str(e.get("suppliedBy")), {})
            originators = [by_id.get(str(o), {}) for o in e.get("originatedBy", []) or []]
            idents = [_str(e.get("software_packageUrl"))] + [
                _str(i.get("identifier"))
                for i in _dicts(e.get("externalIdentifier"))
                if i.get("externalIdentifierType") in self._ID_TYPES
            ]
            refs = list(_dicts(e.get("externalRef")))
            facts.components.append(
                ComponentFacts(
                    label=_str(e.get("name")) or sid,
                    name=_str(e.get("name")),
                    version=_str(e.get("software_packageVersion")),
                    supplier=_str(supplier.get("name")),
                    producer=next((n for o in originators if (n := _str(o.get("name")))), None),
                    creator_contact=any(self._contact(o) for o in originators),
                    identifiers=[i for i in idents if i],
                    hashes={
                        hash_name(str(h.get("algorithm"))): str(h.get("hashValue"))
                        for h in _dicts(e.get("verifiedUsing"))
                        if h.get("type") == "Hash" and _str(h.get("hashValue"))
                    },
                    declared_licenses=[x for x in declared.get(sid, []) if x],
                    concluded_licenses=[x for x in concluded.get(sid, []) if x],
                    source_uri=any(
                        r.get("externalRefType") in ("sourceArtifact", "vcs") for r in refs
                    ),
                    deploy_uri=bool(_str(e.get("software_downloadLocation"))),
                    reachable=sid in linked,
                )
            )
        return facts

    @staticmethod
    def _contact(agent: Mapping[str, Any]) -> bool:
        return any(
            i.get("externalIdentifierType") in ("email", "urlScheme", "other")
            and _str(i.get("identifier"))
            for i in _dicts(agent.get("externalIdentifier"))
        )


class Spdx23Reader(SbomReader):
    """SPDX 2.3 JSON."""

    format_name = "SPDX"
    PATHS: ClassVar[dict[str, str]] = {
        "format": "spdxVersion",
        "authors": 'creationInfo.creators["Person: …" | "Organization: …"]',
        "author_contact": 'creationInfo.creators[] ("… (email)")',
        "tool_names": 'creationInfo.creators["Tool: <name>-<version>"]',
        "tool_versions": 'creationInfo.creators["Tool: <name>-<version>"]',
        "timestamp": "creationInfo.created",
        "sbom_version": "(SPDX 2.3 has no document version field)",
        "sbom_uri": "documentNamespace",
        "generation_context": "(SPDX 2.3 has no generation context field)",
        "signed": "(no inline signature in SPDX 2.3)",
        "completeness_declared": "(SPDX 2.3 has no dependency completeness field)",
        "vulnerabilities": "(SPDX 2.3 cannot carry vulnerabilities)",
        "name": "packages[].name",
        "version": "packages[].versionInfo",
        "supplier": "packages[].supplier",
        "producer": "packages[].originator",
        "creator_contact": 'packages[].originator ("… (email)")',
        "identifiers": "packages[].externalRefs[purl|cpe23Type|cpe22Type|swid]",
        "hashes": "packages[].checksums[]",
        "sha512": "packages[].checksums[algorithm=SHA512]",
        "licenses": "packages[].licenseDeclared | .licenseConcluded",
        "declared_licenses": "packages[].licenseDeclared",
        "concluded_licenses": "packages[].licenseConcluded",
        "licenses_spdx": "packages[].licenseDeclared",
        "source_uri": "packages[].externalRefs[vcs] (none defined in SPDX 2.3)",
        "deploy_uri": "packages[].downloadLocation",
        "reachable": "relationships[DESCRIBES|CONTAINS|DEPENDS_ON] (from SPDXRef-DOCUMENT)",
        "property": "(no SPDX 2.3 field for {name})",
    }
    _ID_TYPES = frozenset({"purl", "cpe23Type", "cpe22Type", "swid"})

    @staticmethod
    def _value(value: object) -> str | None:
        text = _str(value)
        return None if text is None or text in _SPDX2_NONE else text

    def read(self, doc: Mapping[str, Any]) -> SbomFacts:
        creation = doc.get("creationInfo") if isinstance(doc.get("creationInfo"), dict) else {}
        assert isinstance(creation, dict)  # noqa: S101 - narrowed above
        facts = SbomFacts(
            format_name=self.format_name,
            format_version=str(doc.get("spdxVersion") or "unknown").removeprefix("SPDX-"),
            paths=self.PATHS,
            timestamp=_str(creation.get("created")),
            sbom_uri=_str(doc.get("documentNamespace")),
        )
        for creator in creation.get("creators", []) or []:
            kind, _, who = str(creator).partition(":")
            who = who.strip()
            if kind in ("Person", "Organization") and who:
                facts.authors.append(who)
                facts.author_contact = facts.author_contact or bool(_EMAIL_IN_PARENS.search(who))
            elif kind == "Tool" and who:
                m = _TOOL_VERSION.match(who)
                facts.tools.append((m["name"], m["version"]) if m else (who, None))
        edges: dict[str, list[str]] = {}
        for r in _dicts(doc.get("relationships")):
            if r.get("relationshipType") in ("DESCRIBES", "CONTAINS", "DEPENDS_ON"):
                src, dst = str(r.get("spdxElementId")), str(r.get("relatedSpdxElement"))
                edges.setdefault(src, []).append(dst)
        linked = reachable(["SPDXRef-DOCUMENT"], edges)
        for p in _dicts(doc.get("packages")):
            sid = str(p.get("SPDXID"))
            comp = ComponentFacts(
                label=_str(p.get("name")) or sid,
                name=_str(p.get("name")),
                version=self._value(p.get("versionInfo")),
                supplier=self._value(p.get("supplier")),
                producer=self._value(p.get("originator")),
                creator_contact=bool(_EMAIL_IN_PARENS.search(str(p.get("originator") or ""))),
                identifiers=[
                    str(r["referenceLocator"])
                    for r in _dicts(p.get("externalRefs"))
                    if r.get("referenceType") in self._ID_TYPES and _str(r.get("referenceLocator"))
                ],
                hashes={
                    hash_name(str(c.get("algorithm"))): str(c.get("checksumValue"))
                    for c in _dicts(p.get("checksums"))
                    if _str(c.get("checksumValue"))
                },
                deploy_uri=self._value(p.get("downloadLocation")) is not None,
                reachable=sid in linked,
            )
            for key, attr in (
                ("licenseDeclared", "declared_licenses"),
                ("licenseConcluded", "concluded_licenses"),
            ):
                value = self._value(p.get(key))
                if value:
                    getattr(comp, attr).append(value)
            for key, raw in (
                ("supplier", p.get("supplier")),
                ("producer", p.get("originator")),
                ("version", p.get("versionInfo")),
                ("licenses", p.get("licenseDeclared")),
            ):
                if _str(raw) in _SPDX2_NONE:
                    comp.unknown.add(key)
            facts.components.append(comp)
        return facts


READERS: dict[str, SbomReader] = {
    "cyclonedx": CycloneDxReader(),
    "spdx3": Spdx3Reader(),
    "spdx": Spdx23Reader(),
}
