"""Reading a user-supplied SBOM (CycloneDX 1.4-1.7, SPDX 2.3, SPDX 3.0.1 JSON).

The format is detected from the content, never from the file name.  Every format is
brought into the CycloneDX object model of ``cyclonedx-python-lib`` so the merge works
on one model and the output is written by the same serializer as ``-f cyclonedx``.
SPDX documents are first translated into CycloneDX JSON (packages and files become
components, ``DEPENDS_ON``-style relationships become dependencies).

The input is untrusted: it is size-capped, parsed as JSON only, nothing it references
is fetched, invalid purls and hashes are dropped (the purl is kept as a property) and
every component gets a deterministic bom-ref so the output never depends on chance.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import warnings
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.model.service import Service
from packageurl import PackageURL

from startup_sbom.errors import InputError

#: Largest input SBOM accepted (Syft SBOMs of big images are tens of MiB).
MAX_INPUT_BYTES = 256 * 1024 * 1024
#: Prefix of bom-refs given to input elements that had none.
INPUT_REF_PREFIX = "startup-sbom:input:"
INVALID_PURL_PROP = "startup-sbom:input:invalidPurl"

JsonDict = dict[str, Any]

#: Hash content the CycloneDX schema accepts (hex of a known digest length).
_HASH_CONTENT = re.compile(
    r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$"
)
_SERIAL = re.compile(r"^urn:uuid:[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
_TOOL_VERSION = re.compile(r"^(?P<name>.+?)[-\s@]v?(?P<version>\d[\w.+~:-]*)$")
#: SPDX checksum algorithm → CycloneDX hash algorithm.
_HASH_ALGS = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3256": "SHA3-256",
    "sha3384": "SHA3-384",
    "sha3512": "SHA3-512",
    "blake2b256": "BLAKE2b-256",
    "blake2b384": "BLAKE2b-384",
    "blake2b512": "BLAKE2b-512",
    "blake3": "BLAKE3",
}
#: SPDX primary package purpose → CycloneDX component type (default: library).
_PURPOSES = {
    "application": "application",
    "framework": "framework",
    "library": "library",
    "container": "container",
    "operatingsystem": "operating-system",
    "device": "device",
    "firmware": "firmware",
    "file": "file",
}
_NO_VALUE = frozenset({"", "NOASSERTION", "NONE"})


@dataclass(frozen=True, slots=True)
class InputSbom:
    """A parsed input SBOM in the CycloneDX object model, plus where it came from."""

    name: str  # file name, used when the document has no identity of its own
    format: str  # CycloneDX | SPDX
    spec_version: str
    bom: Bom
    identity: str | None  # serialNumber, SPDX documentNamespace or SpdxDocument id
    version: int | None
    sha256: str
    sha512: str

    @property
    def label(self) -> str:
        """``CycloneDX 1.6`` / ``SPDX 2.3``."""
        return f"{self.format} {self.spec_version}"

    def copy_bom(self) -> Bom:
        """A private deep copy of the input BOM that a merge may modify."""
        return copy.deepcopy(self.bom)


# --------------------------------------------------------------------------- walking
def walk_components(bom: Bom) -> Iterator[Component]:
    """Every component except the root (nested ones too), in document order.

    Components nested in ``metadata.component`` come first, then ``components``.
    """
    root = bom.metadata.component
    top = [*(root.components if root is not None else ()), *bom.components]
    stack = list(reversed(top))
    while stack:
        comp = stack.pop()
        yield comp
        stack.extend(reversed(list(comp.components)))


def walk_services(bom: Bom) -> Iterator[Service]:
    """Every service of ``bom`` (nested ones too), in document order."""
    stack = list(reversed(list(bom.services)))
    while stack:
        svc = stack.pop()
        yield svc
        stack.extend(reversed(list(svc.services)))


def tool_name_version(text: str) -> tuple[str, str | None]:
    """``syft-1.18.0`` → ``("syft", "1.18.0")``; no version part gives ``(text, None)``."""
    text = text.strip()
    m = _TOOL_VERSION.match(text)
    if m:
        return m.group("name"), m.group("version")
    return text, None


# --------------------------------------------------------------------------- readers
class SbomReader(ABC):
    """One input format: how to recognise it and how to turn it into CycloneDX JSON."""

    format: ClassVar[str]

    @classmethod
    @abstractmethod
    def accepts(cls, doc: JsonDict) -> bool:
        """Whether ``doc`` is in this reader's format (any version)."""

    @abstractmethod
    def spec_version(self, doc: JsonDict) -> str:
        """The document's spec version; raises :class:`InputError` when unsupported."""

    @abstractmethod
    def identity(self, doc: JsonDict) -> tuple[str | None, int | None]:
        """``(document identity, document version)`` of the input."""

    @abstractmethod
    def to_cyclonedx(self, doc: JsonDict) -> JsonDict:
        """The document as CycloneDX JSON (a new dict; ``doc`` is not modified)."""


class CycloneDxReader(SbomReader):
    """CycloneDX JSON 1.4 to 1.7."""

    format = "CycloneDX"
    VERSIONS: ClassVar[tuple[str, ...]] = ("1.4", "1.5", "1.6", "1.7")

    @classmethod
    def accepts(cls, doc: JsonDict) -> bool:
        return doc.get("bomFormat") == "CycloneDX"

    def spec_version(self, doc: JsonDict) -> str:
        version = str(doc.get("specVersion", ""))
        if version not in self.VERSIONS:
            raise InputError(
                f"CycloneDX {version or '(no specVersion)'} is not supported "
                f"(supported: {', '.join(self.VERSIONS)})"
            )
        return version

    def identity(self, doc: JsonDict) -> tuple[str | None, int | None]:
        serial = doc.get("serialNumber")
        version = doc.get("version")
        return (
            serial if isinstance(serial, str) and serial else None,
            version if isinstance(version, int) and not isinstance(version, bool) else None,
        )

    def to_cyclonedx(self, doc: JsonDict) -> JsonDict:
        return copy.deepcopy(doc)


class Spdx2Reader(SbomReader):
    """SPDX 2.3 JSON (2.2 is accepted too: the JSON layout is the same)."""

    format = "SPDX"
    VERSIONS: ClassVar[tuple[str, ...]] = ("SPDX-2.2", "SPDX-2.3")
    #: Relationship types meaning "element depends on related element" (forward)...
    FORWARD: ClassVar[frozenset[str]] = frozenset({"DEPENDS_ON"})
    #: ...and "related element depends on element" (reverse).
    REVERSE: ClassVar[frozenset[str]] = frozenset(
        {
            "DEPENDENCY_OF",
            "RUNTIME_DEPENDENCY_OF",
            "BUILD_DEPENDENCY_OF",
            "DEV_DEPENDENCY_OF",
            "OPTIONAL_DEPENDENCY_OF",
            "PROVIDED_DEPENDENCY_OF",
            "TEST_DEPENDENCY_OF",
        }
    )

    @classmethod
    def accepts(cls, doc: JsonDict) -> bool:
        return str(doc.get("spdxVersion", "")).startswith("SPDX-2")

    def spec_version(self, doc: JsonDict) -> str:
        version = str(doc.get("spdxVersion"))
        if version not in self.VERSIONS:
            raise InputError(f"{version} is not supported (supported: SPDX-2.3)")
        return version.removeprefix("SPDX-")

    def identity(self, doc: JsonDict) -> tuple[str | None, int | None]:
        ns = doc.get("documentNamespace")
        return (ns if isinstance(ns, str) and ns else None), None

    def to_cyclonedx(self, doc: JsonDict) -> JsonDict:
        comps: dict[str, JsonDict] = {}
        for pkg in _dicts(doc.get("packages")):
            sid = _text(pkg.get("SPDXID"))
            if sid:
                comps[sid] = self._package(pkg, sid)
        for f in _dicts(doc.get("files")):
            sid = _text(f.get("SPDXID"))
            if sid and sid not in comps:
                comps[sid] = _file_component(sid, _text(f.get("fileName")), f.get("checksums"))
        rels = list(_dicts(doc.get("relationships")))
        doc_id = _text(doc.get("SPDXID")) or "SPDXRef-DOCUMENT"
        described = {_text(x) for x in _list(doc.get("documentDescribes"))}
        described |= {
            _text(r.get("relatedSpdxElement"))
            for r in rels
            if r.get("relationshipType") == "DESCRIBES" and r.get("spdxElementId") == doc_id
        }
        described.discard("")
        edges: list[tuple[str, str]] = []
        for r in rels:
            kind = r.get("relationshipType")
            a, b = _text(r.get("spdxElementId")), _text(r.get("relatedSpdxElement"))
            if kind in self.FORWARD:
                edges.append((a, b))
            elif kind in self.REVERSE:
                edges.append((b, a))
        tools = [
            _tool(c.split(":", 1)[1])
            for c in (_text(x) for x in _list(_dict(doc.get("creationInfo")).get("creators")))
            if c.startswith("Tool:")
        ]
        return _assemble(comps, described, edges, tools)

    @staticmethod
    def _package(pkg: JsonDict, sid: str) -> JsonDict:
        comp: JsonDict = {
            "type": _PURPOSES.get(
                _text(pkg.get("primaryPackagePurpose")).replace("-", "").replace("_", "").lower(),
                "library",
            ),
            "bom-ref": sid,
            "name": _text(pkg.get("name")) or sid,
        }
        if version := _text(pkg.get("versionInfo")):
            comp["version"] = version
        if summary := _text(pkg.get("summary")) or _text(pkg.get("description")):
            comp["description"] = summary
        supplier = _agent_name(_text(pkg.get("supplier")))
        if supplier:
            comp["supplier"] = {"name": supplier}
        for ref in _dicts(pkg.get("externalRefs")):
            rtype, locator = _text(ref.get("referenceType")), _text(ref.get("referenceLocator"))
            if rtype == "purl" and locator and "purl" not in comp:
                comp["purl"] = locator
            elif rtype in ("cpe23Type", "cpe22Type") and locator and "cpe" not in comp:
                comp["cpe"] = locator
        lic = _text(pkg.get("licenseDeclared"))
        if lic in _NO_VALUE:
            lic = _text(pkg.get("licenseConcluded"))
        if lic not in _NO_VALUE:
            comp["licenses"] = [{"expression": lic}]
        hashes = _hashes(pkg.get("checksums"), "algorithm", "checksumValue")
        if hashes:
            comp["hashes"] = hashes
        homepage = _text(pkg.get("homepage"))
        if homepage.startswith(("https://", "http://")):
            comp["externalReferences"] = [{"type": "website", "url": homepage}]
        return comp


class Spdx3Reader(SbomReader):
    """SPDX 3.0.1 JSON-LD (the ``@graph`` serialisation)."""

    format = "SPDX"
    VERSIONS: ClassVar[tuple[str, ...]] = ("3.0.0", "3.0.1")

    @classmethod
    def accepts(cls, doc: JsonDict) -> bool:
        context = json.dumps(doc.get("@context", ""))
        return "spdx.org/rdf/3." in context and isinstance(doc.get("@graph"), list)

    def spec_version(self, doc: JsonDict) -> str:
        versions = {
            _text(el.get("specVersion"))
            for el in _dicts(doc.get("@graph"))
            if _kind(el) == "CreationInfo"
        } - {""}
        if not versions:
            context = json.dumps(doc.get("@context", ""))
            versions = {v for v in self.VERSIONS if f"/rdf/{v}/" in context}
        supported = sorted(versions & set(self.VERSIONS))
        if not supported:
            found = ", ".join(sorted(versions)) or "(no specVersion)"
            raise InputError(f"SPDX {found} is not supported (supported: SPDX 3.0.1)")
        return supported[-1]

    def identity(self, doc: JsonDict) -> tuple[str | None, int | None]:
        for el in _dicts(doc.get("@graph")):
            if _kind(el) == "SpdxDocument" and _ident(el):
                return _ident(el), None
        return None, None

    def to_cyclonedx(self, doc: JsonDict) -> JsonDict:
        graph = list(_dicts(doc.get("@graph")))
        by_id = {_ident(el): el for el in graph if _ident(el)}
        licenses: dict[str, str] = {}
        edges: list[tuple[str, str]] = []
        described: set[str] = set()
        for el in graph:
            kind = _kind(el)
            if kind == "SpdxDocument":
                described |= {_text(x) for x in _list(el.get("rootElement"))}
            elif kind == "Relationship":
                rtype = _text(el.get("relationshipType"))
                src, targets = _text(el.get("from")), [_text(x) for x in _list(el.get("to"))]
                if rtype == "dependsOn":
                    edges += [(src, t) for t in targets]
                elif rtype == "describes":
                    described |= set(targets)
                elif rtype in ("hasDeclaredLicense", "hasConcludedLicense") and targets:
                    expr = _text(by_id.get(targets[0], {}).get("simplelicensing_licenseExpression"))
                    if expr and (rtype == "hasDeclaredLicense" or src not in licenses):
                        licenses[src] = expr
        comps: dict[str, JsonDict] = {}
        for el in graph:
            kind, sid = _kind(el), _ident(el)
            if not sid:
                continue
            if kind == "Package":
                comps[sid] = self._package(el, sid, by_id, licenses.get(sid))
            elif kind == "File":
                comps[sid] = _file_component(sid, _text(el.get("name")), el.get("verifiedUsing"))
        tools = [
            _tool(_text(el.get("name")))
            for el in graph
            if _kind(el) == "Tool" and _text(el.get("name"))
        ]
        described.discard("")
        return _assemble(comps, described, edges, tools)

    @staticmethod
    def _package(
        el: JsonDict, sid: str, by_id: dict[str, JsonDict], license_expr: str | None
    ) -> JsonDict:
        purpose = _text(el.get("software_primaryPurpose")).replace("_", "").lower()
        comp: JsonDict = {
            "type": _PURPOSES.get(purpose, "library"),
            "bom-ref": sid,
            "name": _text(el.get("name")) or sid,
        }
        if version := _text(el.get("software_packageVersion")):
            comp["version"] = version
        if summary := _text(el.get("summary")) or _text(el.get("description")):
            comp["description"] = summary
        if purl := _text(el.get("software_packageUrl")):
            comp["purl"] = purl
        for ident in _dicts(el.get("externalIdentifier")):
            itype, value = (
                _text(ident.get("externalIdentifierType")),
                _text(ident.get("identifier")),
            )
            if itype == "packageUrl" and value and "purl" not in comp:
                comp["purl"] = value
            elif itype in ("cpe23", "cpe22") and value and "cpe" not in comp:
                comp["cpe"] = value
        supplier = by_id.get(_text(el.get("suppliedBy")), {})
        if name := _text(supplier.get("name")):
            comp["supplier"] = {"name": name}
        if license_expr and license_expr not in _NO_VALUE:
            comp["licenses"] = [{"expression": license_expr}]
        hashes = _hashes(el.get("verifiedUsing"), "algorithm", "hashValue")
        if hashes:
            comp["hashes"] = hashes
        homepage = _text(el.get("software_homePage"))
        if homepage.startswith(("https://", "http://")):
            comp["externalReferences"] = [{"type": "website", "url": homepage}]
        return comp


READERS: tuple[type[SbomReader], ...] = (CycloneDxReader, Spdx2Reader, Spdx3Reader)


# --------------------------------------------------------------------------- loading
def read_sbom(path: Path) -> InputSbom:
    """Read, detect and parse the SBOM at ``path`` (a host file the user named)."""
    path = Path(path)
    try:
        if not path.is_file():
            raise InputError(f"input SBOM is not a regular file: {path}")
        size = path.stat().st_size
        if size > MAX_INPUT_BYTES:
            raise InputError(
                f"input SBOM is {size:,} bytes; the limit is {MAX_INPUT_BYTES:,} bytes"
            )
        raw = path.read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read input SBOM {path}: {exc}") from exc
    return parse_sbom(raw, name=path.name)


def parse_sbom(raw: bytes, *, name: str = "input.json") -> InputSbom:
    """Detect the format of ``raw`` (JSON bytes) and parse it."""
    if len(raw) > MAX_INPUT_BYTES:
        raise InputError(f"input SBOM is larger than {MAX_INPUT_BYTES:,} bytes")
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise InputError(f"input SBOM is not UTF-8 text: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise InputError(f"input SBOM is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise InputError("input SBOM must be a JSON object")
    reader_cls = next((r for r in READERS if r.accepts(doc)), None)
    if reader_cls is None:
        raise InputError(
            "input is neither CycloneDX JSON (bomFormat), SPDX 2 JSON (spdxVersion) "
            "nor SPDX 3 JSON-LD (@context + @graph)"
        )
    reader = reader_cls()
    spec = reader.spec_version(doc)
    identity, version = reader.identity(doc)
    try:
        cdx = reader.to_cyclonedx(doc)
        _sanitise(cdx)
        with warnings.catch_warnings():  # deprecated fields are the input tool's business
            warnings.simplefilter("ignore", DeprecationWarning)
            bom = Bom.from_json(cdx)  # type: ignore[attr-defined]
    except InputError:
        raise
    except (RecursionError, MemoryError) as exc:
        raise InputError(f"input SBOM is too deeply nested or too large: {exc!r}") from exc
    except Exception as exc:  # the library raises many exception types on bad input
        raise InputError(f"input SBOM could not be parsed as {reader.format}: {exc}") from exc
    if not isinstance(bom, Bom):  # pragma: no cover - defensive
        raise InputError("input SBOM could not be parsed")
    _assign_refs(bom)
    return InputSbom(
        name=name,
        format=reader.format,
        spec_version=spec,
        bom=bom,
        identity=identity,
        version=version,
        sha256=hashlib.sha256(raw).hexdigest(),
        sha512=hashlib.sha512(raw).hexdigest(),
    )


def _sanitise(doc: JsonDict) -> None:
    """Drop values the CycloneDX model or schema would reject, in place.

    A malformed purl is moved to a property (it is still the input tool's claim), a
    malformed serial number and a hash that is not hex of a known digest length are
    dropped, so one bad entry cannot
    make the whole document unreadable or the output schema-invalid.
    """
    serial = doc.get("serialNumber")
    if serial is not None and not _SERIAL.match(str(serial)):
        doc.pop("serialNumber")  # still recorded as the input's identity
    meta = _dict(doc.get("metadata"))
    stack: list[Any] = [*_list(doc.get("components")), meta.get("component")]
    tools = meta.get("tools")
    if isinstance(tools, dict):
        stack += _list(tools.get("components"))
    while stack:
        comp = stack.pop()
        if not isinstance(comp, dict):
            continue
        stack += _list(comp.get("components"))
        purl = comp.get("purl")
        if purl is not None:
            try:
                PackageURL.from_string(str(purl))
            except ValueError:
                comp.pop("purl")
                props = comp.setdefault("properties", [])
                if isinstance(props, list):
                    props.append({"name": INVALID_PURL_PROP, "value": str(purl)[:1024]})
        if isinstance(comp.get("hashes"), list):
            comp["hashes"] = [
                h
                for h in comp["hashes"]
                if isinstance(h, dict) and _HASH_CONTENT.match(str(h.get("content", "")))
            ]


def _assign_refs(bom: Bom) -> None:
    """Give every component and service without a bom-ref a deterministic one."""
    nodes: list[Component | Service] = []
    if bom.metadata.component is not None:
        nodes.append(bom.metadata.component)
    nodes += list(walk_components(bom))
    nodes += list(walk_services(bom))
    nodes += [*bom.metadata.tools.components, *bom.metadata.tools.services]
    for n, node in enumerate(nodes, start=1):
        if node.bom_ref.value is None:
            node.bom_ref.value = f"{INPUT_REF_PREFIX}{n}"
    # bom-refs take part in the ordering of the library's sorted sets: re-sort them
    for comp in [*([bom.metadata.component] if bom.metadata.component else []), *nodes]:
        if isinstance(comp, Component):
            comp.components = list(comp.components)
        else:
            comp.services = list(comp.services)
    bom.components = list(bom.components)
    bom.services = list(bom.services)
    tools = bom.metadata.tools
    tools.components, tools.services = list(tools.components), list(tools.services)


# --------------------------------------------------------------------------- SPDX helpers
def _assemble(
    comps: dict[str, JsonDict],
    described: set[str],
    edges: list[tuple[str, str]],
    tools: list[JsonDict],
) -> JsonDict:
    """CycloneDX JSON from translated SPDX elements."""
    out: JsonDict = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}
    meta: JsonDict = {}
    if tools:
        meta["tools"] = {"components": tools}
    roots = [d for d in sorted(described) if d in comps]
    if len(roots) == 1:  # the one package the document describes is its subject
        meta["component"] = comps.pop(roots[0])
    if meta:
        out["metadata"] = meta
    out["components"] = list(comps.values())
    known = set(comps) | ({meta["component"]["bom-ref"]} if "component" in meta else set())
    deps: dict[str, set[str]] = {}
    for a, b in edges:
        if a in known and b in known and a != b:
            deps.setdefault(a, set()).add(b)
    out["dependencies"] = [{"ref": a, "dependsOn": sorted(b)} for a, b in sorted(deps.items())]
    return out


def _file_component(sid: str, name: str, checksums: object) -> JsonDict:
    comp: JsonDict = {"type": "file", "bom-ref": sid, "name": name or sid}
    hashes = _hashes(checksums, "algorithm", "checksumValue") or _hashes(
        checksums, "algorithm", "hashValue"
    )
    if hashes:
        comp["hashes"] = hashes
    return comp


def _hashes(items: object, alg_key: str, value_key: str) -> list[JsonDict]:
    out = []
    for item in _dicts(items):
        alg = _HASH_ALGS.get(re.sub(r"[^a-z0-9]", "", _text(item.get(alg_key)).lower()))
        value = _text(item.get(value_key))
        if alg and _HASH_CONTENT.match(value):
            out.append({"alg": alg, "content": value.lower()})
    return out


def _tool(text: str) -> JsonDict:
    name, version = tool_name_version(text)
    tool: JsonDict = {"type": "application", "name": name or "unknown"}
    if version:
        tool["version"] = version
    return tool


def _agent_name(text: str) -> str:
    """``Organization: Debian (x@y)`` → ``Debian``; ``NOASSERTION`` → ``""``."""
    if text in _NO_VALUE:
        return ""
    _, _, rest = text.partition(":")
    return re.sub(r"\s*\([^)]*\)\s*$", "", rest or text).strip()


def _kind(el: JsonDict) -> str:
    """SPDX 3 element type without its profile prefix (``software_Package`` → ``Package``)."""
    raw = _text(el.get("type")) or _text(el.get("@type"))
    return re.split(r"[_:]", raw)[-1] if raw else ""


def _ident(el: JsonDict) -> str:
    return _text(el.get("spdxId")) or _text(el.get("@id"))


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _dict(value: object) -> JsonDict:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _dicts(value: object) -> Iterator[JsonDict]:
    return (x for x in _list(value) if isinstance(x, dict))
