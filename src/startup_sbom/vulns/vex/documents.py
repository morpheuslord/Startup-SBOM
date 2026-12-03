"""Readers for the three VEX document formats: OpenVEX, CycloneDX VEX and CSAF 2.0 VEX.

Each reader turns a parsed JSON document into :class:`VexStatement` objects.  The
documents are untrusted input: unknown fields are ignored, malformed statements are
skipped, free text is size-capped, and a document that is not one of the three
formats is refused with :class:`~startup_sbom.errors.ParseError`.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from collections import defaultdict
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from startup_sbom.errors import ParseError
from startup_sbom.models import VexOrigin, VulnStatus
from startup_sbom.vulns.vex.statements import (
    JUSTIFICATIONS,
    VexProduct,
    VexStatement,
    clip,
    parse_purl,
    vex_status,
)

MAX_VEX_BYTES = 64 * 1024 * 1024

#: Publisher namespaces whose CSAF product trees use a known platform CPE scheme.
PUBLISHER_VENDORS: Mapping[str, str] = {"redhat.com": "redhat", "suse.com": "suse"}


def _dicts(value: object) -> Iterator[Mapping[str, Any]]:
    if isinstance(value, list):
        yield from (v for v in value if isinstance(v, Mapping))


def _obj(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _strs(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


class VexFormat(ABC):
    """One VEX document format."""

    name: str

    @abstractmethod
    def detect(self, doc: Mapping[str, Any]) -> bool:
        """Whether ``doc`` is a document of this format."""

    @abstractmethod
    def parse(
        self, doc: Mapping[str, Any], *, source: str, origin: VexOrigin, vendor: str | None
    ) -> list[VexStatement]:
        """The statements of ``doc``; malformed statements are skipped."""


class OpenVexFormat(VexFormat):
    """OpenVEX 0.2.0 (and the 0.0.x layout with string vulnerabilities/subcomponents)."""

    name = "openvex"

    def detect(self, doc: Mapping[str, Any]) -> bool:
        ctx = doc.get("@context")
        return isinstance(ctx, str) and "openvex.dev/ns" in ctx

    def parse(
        self, doc: Mapping[str, Any], *, source: str, origin: VexOrigin, vendor: str | None
    ) -> list[VexStatement]:
        author = clip(doc.get("author"))
        out: list[VexStatement] = []
        for stmt in _dicts(doc.get("statements")):
            vuln = stmt.get("vulnerability")
            if isinstance(vuln, Mapping):
                name = vuln.get("name") or vuln.get("@id")
                aliases = _strs(vuln.get("aliases"))
            else:
                name, aliases = vuln, []
            status = vex_status(stmt.get("status"))
            products = tuple(self._products(stmt))
            if not isinstance(name, str) or not name.strip() or status is None or not products:
                continue
            justification = stmt.get("justification")
            out.append(
                VexStatement(
                    vulnerability=name.strip(),
                    ids=VexStatement.id_set([name, *aliases]),
                    products=products,
                    status=status,
                    origin=origin,
                    source=source,
                    author=author,
                    vendor=vendor,
                    justification=justification if justification in JUSTIFICATIONS else None,
                    statement=clip(stmt.get("impact_statement")) or clip(stmt.get("status_notes")),
                    action=clip(stmt.get("action_statement")),
                    timestamp=clip(stmt.get("timestamp")) or clip(doc.get("timestamp")),
                )
            )
        return out

    @staticmethod
    def _identity(product: object) -> VexProduct | None:
        if isinstance(product, str):
            return VexProduct(product, parse_purl(product))
        if not isinstance(product, Mapping):
            return None
        ids = product.get("identifiers")
        purl = ids.get("purl") if isinstance(ids, Mapping) else None
        label = product.get("@id") or purl
        if not isinstance(label, str):
            return None
        return VexProduct(label, parse_purl(purl) or parse_purl(label))

    def _products(self, stmt: Mapping[str, Any]) -> Iterator[VexProduct]:
        legacy_subs = stmt.get("subcomponents")
        products = stmt.get("products")
        for product in products if isinstance(products, list) else []:
            subs = product.get("subcomponents") if isinstance(product, Mapping) else None
            # a statement about subcomponents of an image speaks about those packages
            chosen = subs or legacy_subs or [product]
            for item in chosen if isinstance(chosen, list) else []:
                ident = self._identity(item)
                if ident is not None:
                    yield ident


class CycloneDxVexFormat(VexFormat):
    """CycloneDX 1.4+ VEX: ``vulnerabilities[].analysis`` with ``affects`` refs."""

    name = "cyclonedx"
    STATES: Mapping[str, VulnStatus] = {
        "resolved": VulnStatus.FIXED,
        "resolved_with_pedigree": VulnStatus.FIXED,
        "exploitable": VulnStatus.AFFECTED,
        "in_triage": VulnStatus.UNDER_INVESTIGATION,
        "false_positive": VulnStatus.NOT_AFFECTED,
        "not_affected": VulnStatus.NOT_AFFECTED,
    }
    #: CycloneDX justifications mapped onto the OpenVEX/CSAF labels.
    JUSTIFICATIONS: Mapping[str, str] = {
        "code_not_present": "vulnerable_code_not_present",
        "code_not_reachable": "vulnerable_code_not_in_execute_path",
        "requires_configuration": "vulnerable_code_cannot_be_controlled_by_adversary",
        "requires_dependency": "component_not_present",
        "requires_environment": "vulnerable_code_cannot_be_controlled_by_adversary",
        "protected_by_compiler": "inline_mitigations_already_exist",
        "protected_at_runtime": "inline_mitigations_already_exist",
        "protected_at_perimeter": "inline_mitigations_already_exist",
        "protected_by_mitigating_control": "inline_mitigations_already_exist",
    }

    def detect(self, doc: Mapping[str, Any]) -> bool:
        return doc.get("bomFormat") == "CycloneDX" and isinstance(doc.get("vulnerabilities"), list)

    def parse(
        self, doc: Mapping[str, Any], *, source: str, origin: VexOrigin, vendor: str | None
    ) -> list[VexStatement]:
        meta = _obj(doc.get("metadata"))
        refs = dict(self._component_purls(doc.get("components")))
        author = clip(_obj(meta.get("supplier")).get("name"))
        out: list[VexStatement] = []
        for vuln in _dicts(doc.get("vulnerabilities")):
            name = vuln.get("id")
            analysis = vuln.get("analysis")
            if not isinstance(name, str) or not name.strip() or not isinstance(analysis, Mapping):
                continue
            status = self.STATES.get(str(analysis.get("state", "")))
            products = tuple(self._affects(vuln.get("affects"), refs))
            if status is None or not products:
                continue
            aliases = [r.get("id") for r in _dicts(vuln.get("references"))]
            responses = ", ".join(_strs(analysis.get("response"))) or None
            out.append(
                VexStatement(
                    vulnerability=name.strip(),
                    ids=VexStatement.id_set([name, *aliases]),
                    products=products,
                    status=status,
                    origin=origin,
                    source=source,
                    author=author,
                    vendor=vendor,
                    justification=self.JUSTIFICATIONS.get(str(analysis.get("justification"))),
                    statement=clip(analysis.get("detail")),
                    action=clip(responses),
                    timestamp=clip(analysis.get("lastUpdated")) or clip(meta.get("timestamp")),
                )
            )
        return out

    def _component_purls(self, components: object) -> Iterator[tuple[str, str]]:
        for comp in _dicts(components):
            ref, purl = comp.get("bom-ref"), comp.get("purl")
            if isinstance(ref, str) and isinstance(purl, str):
                yield ref, purl
            yield from self._component_purls(comp.get("components"))

    @staticmethod
    def _affects(affects: object, refs: Mapping[str, str]) -> Iterator[VexProduct]:
        for item in _dicts(affects):
            ref = item.get("ref")
            if not isinstance(ref, str) or not ref:
                continue
            # BOM-Link (urn:cdx:<serial>/<version>#<bom-ref>) or a plain bom-ref
            bom_link = ref.startswith("urn:cdx:") and "#" in ref
            local = unquote(ref.split("#", 1)[1]) if bom_link else ref
            purl = parse_purl(local) or parse_purl(refs.get(local))
            if purl is not None:
                yield VexProduct(ref, purl)


class CsafVexFormat(VexFormat):
    """CSAF 2.0 documents of category ``csaf_vex`` (Red Hat, SUSE and others)."""

    name = "csaf"
    CATEGORIES: Mapping[str, VulnStatus] = {
        "fixed": VulnStatus.FIXED,
        "first_fixed": VulnStatus.FIXED,
        "known_affected": VulnStatus.AFFECTED,
        "first_affected": VulnStatus.AFFECTED,
        "last_affected": VulnStatus.AFFECTED,
        "known_not_affected": VulnStatus.NOT_AFFECTED,
        "under_investigation": VulnStatus.UNDER_INVESTIGATION,
    }
    #: Vendors put their severity rating into the impact threat; that is not a statement.
    _SEVERITY_WORDS = frozenset(
        {"none", "low", "moderate", "medium", "important", "high", "critical"}
    )

    def detect(self, doc: Mapping[str, Any]) -> bool:
        meta = doc.get("document")
        return (
            isinstance(meta, Mapping)
            and meta.get("category") == "csaf_vex"
            and str(meta.get("csaf_version", "")).startswith("2.")
        )

    def parse(
        self, doc: Mapping[str, Any], *, source: str, origin: VexOrigin, vendor: str | None
    ) -> list[VexStatement]:
        meta = _obj(doc.get("document"))
        publisher = _obj(meta.get("publisher"))
        author = clip(publisher.get("name"))
        vendor = vendor or self.vendor_for(publisher.get("namespace"))
        stamp = clip(_obj(meta.get("tracking")).get("current_release_date"))
        tree = _obj(doc.get("product_tree"))
        products = self.products(tree)
        groups = {
            g["group_id"]: _strs(g.get("product_ids"))
            for g in _dicts(tree.get("product_groups"))
            if isinstance(g.get("group_id"), str)
        }
        out: list[VexStatement] = []
        for vuln in _dicts(doc.get("vulnerabilities")):
            ids = [vuln.get("cve")] + [i.get("text") for i in _dicts(vuln.get("ids"))]
            names = [i.strip() for i in ids if isinstance(i, str) and i.strip()]
            if not names:
                continue
            details = self._product_details(vuln, groups)
            states = _obj(vuln.get("product_status"))
            grouped: dict[tuple[Any, ...], list[VexProduct]] = defaultdict(list)
            for category, status in self.CATEGORIES.items():
                for pid in _strs(states.get(category)):
                    product = products.get(pid)
                    if product is None or product.purl is None:
                        continue
                    justification, statement, action = details.get(pid, (None, None, None))
                    grouped[(status, justification, statement, action)].append(product)
            for (status, justification, statement, action), prods in grouped.items():
                out.append(
                    VexStatement(
                        vulnerability=names[0],
                        ids=VexStatement.id_set(names),
                        products=tuple(prods),
                        status=status,
                        origin=origin,
                        source=source,
                        author=author,
                        vendor=vendor,
                        justification=justification,
                        statement=statement,
                        action=action,
                        timestamp=stamp,
                    )
                )
        return out

    @staticmethod
    def vendor_for(namespace: object) -> str | None:
        """Vendor key of a publisher namespace URL (``https://www.redhat.com`` → redhat)."""
        if not isinstance(namespace, str):
            return None
        host = (urlsplit(namespace).hostname or "").lower()
        for domain, key in PUBLISHER_VENDORS.items():
            if host == domain or host.endswith("." + domain):
                return key
        return None

    @classmethod
    def products(cls, tree: Mapping[str, Any]) -> dict[str, VexProduct]:
        """Every product id of a product tree, with its purl and platform CPE."""
        base: dict[str, tuple[str | None, str | None]] = {}  # product_id -> (purl, cpe)
        for node in cls._full_names(tree):
            helper = _obj(node.get("product_identification_helper"))
            purl, cpe = helper.get("purl"), helper.get("cpe")
            base[node["product_id"]] = (
                purl if isinstance(purl, str) else None,
                cpe if isinstance(cpe, str) else None,
            )
        out = {pid: VexProduct(pid, parse_purl(purl)) for pid, (purl, _) in base.items()}
        for rel in _dicts(tree.get("relationships")):
            full = rel.get("full_product_name")
            pid = full.get("product_id") if isinstance(full, Mapping) else None
            comp = base.get(str(rel.get("product_reference")))
            platform = base.get(str(rel.get("relates_to_product_reference")))
            if not isinstance(pid, str) or comp is None or platform is None:
                continue
            out[pid] = VexProduct(pid, parse_purl(comp[0]), platform[1])
        return out

    @classmethod
    def _full_names(cls, tree: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
        for node in _dicts(tree.get("full_product_names")):
            if isinstance(node.get("product_id"), str):
                yield node
        stack = list(_dicts(tree.get("branches")))
        while stack:
            branch = stack.pop()
            product = branch.get("product")
            if isinstance(product, Mapping) and isinstance(product.get("product_id"), str):
                yield product
            stack.extend(_dicts(branch.get("branches")))

    def _product_details(
        self, vuln: Mapping[str, Any], groups: Mapping[str, list[str]]
    ) -> dict[str, tuple[str | None, str | None, str | None]]:
        """Per product: (justification flag, impact statement, remediation)."""

        def targets(item: Mapping[str, Any]) -> list[str]:
            pids = _strs(item.get("product_ids"))
            for gid in _strs(item.get("group_ids")):
                pids.extend(groups.get(gid, []))
            return pids

        flags: dict[str, str] = {}
        for flag in _dicts(vuln.get("flags")):
            if flag.get("label") in JUSTIFICATIONS:
                for pid in targets(flag):
                    flags[pid] = str(flag["label"])
        impact: dict[str, str] = {}
        for threat in _dicts(vuln.get("threats")):
            text = clip(threat.get("details"))
            if (
                threat.get("category") == "impact"
                and text
                and text.lower() not in self._SEVERITY_WORDS
            ):
                for pid in targets(threat):
                    impact[pid] = text
        action: dict[str, str] = {}
        for rem in _dicts(vuln.get("remediations")):
            text = clip(f"{rem.get('category', 'remediation')}: {rem.get('details', '')}")
            for pid in targets(rem):
                action.setdefault(pid, text or "")
        keys = set(flags) | set(impact) | set(action)
        return {k: (flags.get(k), impact.get(k), action.get(k) or None) for k in keys}


VEX_FORMATS: tuple[VexFormat, ...] = (OpenVexFormat(), CycloneDxVexFormat(), CsafVexFormat())


@dataclass(frozen=True, slots=True)
class VexDocument:
    """A parsed VEX document."""

    source: str
    format: str
    statements: tuple[VexStatement, ...]

    @classmethod
    def parse(
        cls, data: bytes, *, source: str, origin: VexOrigin, vendor: str | None = None
    ) -> VexDocument:
        """Parse ``data``; raises :class:`ParseError` for anything that is not VEX."""
        if len(data) > MAX_VEX_BYTES:
            raise ParseError(f"{source}: VEX document larger than {MAX_VEX_BYTES} bytes")
        try:
            doc = json.loads(data)
        except (ValueError, RecursionError) as exc:
            raise ParseError(f"{source}: not a JSON document ({exc})") from exc
        if not isinstance(doc, Mapping):
            raise ParseError(f"{source}: not a VEX document (top level is not an object)")
        for fmt in VEX_FORMATS:
            if fmt.detect(doc):
                try:
                    statements = fmt.parse(doc, source=source, origin=origin, vendor=vendor)
                except (KeyError, TypeError, AttributeError, ValueError) as exc:
                    raise ParseError(f"{source}: malformed {fmt.name} document ({exc})") from exc
                return cls(source, fmt.name, tuple(statements))
        raise ParseError(f"{source}: not an OpenVEX, CycloneDX VEX or CSAF 2.0 VEX document")

    @classmethod
    def load(cls, path: Path) -> VexDocument:
        """Read an operator-supplied VEX file (``--vex``)."""
        try:
            with path.open("rb") as fh:
                data = fh.read(MAX_VEX_BYTES + 1)
        except OSError as exc:
            raise ParseError(f"cannot read VEX file {path.name}: {exc.strerror or exc}") from exc
        # the report names the file and its digest, never the host path
        label = f"{path.name} (sha256:{hashlib.sha256(data).hexdigest()[:12]})"
        return cls.parse(data, source=label, origin=VexOrigin.USER)
