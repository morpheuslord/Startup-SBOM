"""Merging Startup-SBOM's analysis into a user-supplied SBOM (enrich mode).

:class:`Enrichment` is the :class:`~startup_sbom.report.cyclonedx.BomOverlay` that
``-f cyclonedx`` (and ``-f cdx-vex``) apply when ``--sbom`` is given.  The output
keeps every input component, service, dependency and vulnerability.  An input
component that matches a scanned package takes that package's place: it receives
the package's ``startup-sbom:`` properties and every dependency edge, service link
and vulnerability Startup-SBOM has for the package.  Input components the scan did
not see are kept with ``startup-sbom:observed=false``; scanned packages the input
lacks are added with ``startup-sbom:join=only-in-scan``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from cyclonedx.model import (
    ExternalReference,
    ExternalReferenceType,
    HashAlgorithm,
    HashType,
    Property,
    XsUri,
)
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.service import Service as CdxService
from cyclonedx.model.tool import ToolRepository
from cyclonedx.model.vulnerability import Vulnerability as CdxVulnerability

from startup_sbom.enrich.inputs import InputSbom, read_sbom, walk_components, walk_services
from startup_sbom.enrich.join import JoinResult, JoinSummary, SbomJoin
from startup_sbom.models import Report, SSVCDecision, Threat, TriggerKind
from startup_sbom.report.cyclonedx import (
    NS,
    DependencyGraph,
    container_component,
    os_ref,
    package_instances,
    package_refs,
    prop,
    safe_url,
    service_ref,
    vuln_ref,
)
from startup_sbom.report.native import scan_uuid
from startup_sbom.threat.reachability import SystemIndex, classify, is_kernel_package
from startup_sbom.threat.triggers import NETWORK, build_triggers

TOOL_REF = "tool:startup-sbom"
#: Our properties on an input component replace stale ones from an earlier enrichment,
#: except the markers the input reader itself adds.
_STALE = f"{NS}:"
_KEEP = f"{NS}:input:"
_BOOT = frozenset({TriggerKind.BOOT, TriggerKind.ENTRYPOINT})
_SSVC_RANK = {d: i for i, d in enumerate(SSVCDecision)}

MATCHED = "matched"
ONLY_IN_INPUT = "only-in-input"
ONLY_IN_SCAN = "only-in-scan"


class ComponentInsights:
    """Startup-SBOM's per-package verdicts as ``startup-sbom:`` properties.

    Reuses the threat engine's reachability classification and trigger builder, so
    these properties agree with the threats in the native report.
    """

    def __init__(self, report: Report) -> None:
        self._index = SystemIndex(report)
        # Only packages that a service, binary or library link names can be reached;
        # everything else is "installed" without running the classifier.
        self._reachable: set[str] = {p for s in report.services for p in s.packages}
        for b in report.binaries:
            if b.package:
                self._reachable.add(b.package)
            self._reachable.update(lib.package for lib in b.libraries if lib.package)
        self._threats: dict[str, list[Threat]] = {}
        for t in report.threats:
            self._threats.setdefault(t.package, []).append(t)
        self._chains: dict[str, set[str]] = {}
        for chain in report.attack_chains:
            for step in chain.steps:
                if step.threat:
                    self._chains.setdefault(step.threat, set()).add(chain.id)

    def properties(self, package_id: str) -> list[Property]:
        """``runs-at-boot``, ``network-exposed``, ``triggers``, ``ssvc``, ``chain-ids``."""
        pkg = self._index.packages.get(package_id)
        triggers = []
        if pkg is not None and (package_id in self._reachable or is_kernel_package(pkg)):
            triggers = build_triggers(self._index, classify(self._index, pkg), pkg)
        boot = any(t.kind in _BOOT for t in triggers)
        exposed = any(t.fired_by == NETWORK for t in triggers)
        props = [
            prop("runs-at-boot", str(boot).lower()),
            prop("network-exposed", str(exposed).lower()),
        ]
        props += [prop("triggers", f"{t.kind.value} {t.subject} ({t.fired_by})") for t in triggers]
        threats = self._threats.get(package_id, [])
        decisions = [t.ssvc.decision for t in threats if t.ssvc is not None]
        if decisions:
            props.append(prop("ssvc", max(decisions, key=_SSVC_RANK.__getitem__).value))
        chains = sorted({c for t in threats for c in self._chains.get(t.id, ())})
        props += [prop("chain-ids", c) for c in chains]
        return props


@dataclass(slots=True)
class _Plan:
    """The join of one report against the input, and the bom-ref each of ours ends up as."""

    join: JoinResult
    refs: dict[str, str]  # bom-ref in the plain SBOM -> bom-ref in the enriched SBOM
    replaced: set[str]  # our bom-refs whose element an input element replaces


class Enrichment:
    """Merges the Startup-SBOM SBOM into an input SBOM (a ``BomOverlay``)."""

    def __init__(self, source: InputSbom) -> None:
        self.source = source
        self._plans: dict[str, _Plan] = {}

    @classmethod
    def load(cls, path: Path) -> Enrichment:
        """Read the SBOM at ``path``; raises :class:`~startup_sbom.errors.InputError`."""
        return cls(read_sbom(path))

    # ------------------------------------------------------------------ BomOverlay
    def serial(self, report: Report) -> uuid.UUID:
        """Serial number of the enriched SBOM (deterministic from the scan id)."""
        return scan_uuid(report, "enrich")

    def ref_for(self, report: Report, ref: str) -> str:
        """bom-ref that ``ref`` of the plain SBOM has in the enriched one."""
        return self.plan(report).refs.get(ref, ref)

    def apply(self, bom: Bom, report: Report) -> Bom:
        """The enriched SBOM built from the plain one."""
        return _Merge(self, report, bom).build()

    # ------------------------------------------------------------------ join
    def attach(self, report: Report) -> JoinSummary:
        """Join ``report`` to the input; notes an obviously unrelated input as a warning."""
        summary = self.plan(report).join.summary
        packages = summary.input_components - summary.only_in_input_files
        if report.packages and packages and summary.matched == 0:
            report.warnings.append(
                f"enrich: no component of the input SBOM ({self.source.name}) matches a "
                "scanned package; is it an SBOM of this target?"
            )
        return summary

    def plan(self, report: Report) -> _Plan:
        """Join result and bom-ref mapping for ``report`` (computed once per scan)."""
        key = report.metadata.scan_id
        if key not in self._plans:
            self._plans[key] = self._make_plan(report)
        return self._plans[key]

    def _make_plan(self, report: Report) -> _Plan:
        src = self.source.bom
        comps = list(walk_components(src))
        join = SbomJoin(report).match(comps)
        taken = _input_refs(src)
        refs: dict[str, str] = {}
        replaced: set[str] = set()

        def replace(ours: str, theirs: str) -> None:
            refs[ours] = theirs
            replaced.add(ours)

        def keep(ours: str) -> None:
            new, n = ours, 1
            while new in taken:
                n += 1
                new = f"{ours}~startup-sbom{n}"
            taken.add(new)
            refs[ours] = new

        pkg_refs = package_refs(report)
        for i in sorted(join.matches):
            ours = pkg_refs[join.matches[i].package]
            if ours not in refs:
                replace(ours, str(comps[i].bom_ref))
        root_ref = str(container_component(report).bom_ref) if report.container else os_ref(report)
        if src.metadata.component is not None:
            replace(root_ref, str(src.metadata.component.bom_ref))
        if report.container is not None and join.os_components:
            replace(os_ref(report), str(comps[min(join.os_components)].bom_ref))
        ours_all = [root_ref, os_ref(report), TOOL_REF]
        ours_all += [ref for _pkg, ref in package_instances(report)]
        ours_all += [service_ref(s) for s in report.services]
        ours_all += [vuln_ref(v) for v in report.vulnerabilities]
        for ref in sorted(set(ours_all) - set(refs)):
            keep(ref)
        return _Plan(join=join, refs=refs, replaced=replaced)


class _Merge:
    """One enriched BOM: built from the plain SBOM and a private copy of the input."""

    def __init__(self, enrichment: Enrichment, report: Report, bom: Bom) -> None:
        self.source = enrichment.source
        self.plan = enrichment.plan(report)
        self.serial = enrichment.serial(report)
        self.report = report
        self.ours = bom
        self.input = self.source.copy_bom()
        self.insights = ComponentInsights(report)
        self.dropped_edges = 0

    def build(self) -> Bom:
        ours, src, refs = self.ours, self.input, self.plan.refs
        # Edges by plain bom-ref, captured before any of our refs is renamed.
        edges = [(str(d.ref), [str(x.ref) for x in d.dependencies]) for d in ours.dependencies]
        by_ref = {str(c.bom_ref): c for c in ours.components}
        if ours.metadata.component is not None:
            by_ref[str(ours.metadata.component.bom_ref)] = ours.metadata.component

        self._mark_input(by_ref)
        kept = self._mark_ours()
        root = src.metadata.component
        if root is None:
            root = ours.metadata.component
            if root is not None:
                self._rename(root)
        else:
            our_root = ours.metadata.component
            _add(root, _ns_props(our_root) if our_root is not None else [])

        for node in [*ours.services, *ours.metadata.tools.components]:
            self._rename(node)
        vulns = list(ours.vulnerabilities)
        for v in vulns:
            self._rename(v)
            for target in v.affects:
                target.ref = refs.get(target.ref, target.ref)
        vulns += _new_vulnerabilities(src.vulnerabilities, vulns)

        out = Bom(
            serial_number=self.serial,
            version=1,
            metadata=self._metadata(root),
            components=[*src.components, *kept],
            services=[*ours.services, *src.services],
            vulnerabilities=vulns,
            external_references=[
                *ours.external_references,
                *src.external_references,
                self._input_reference(),
            ],
        )
        self._dependencies(out, edges)
        out.metadata.properties.update(self._summary_props())
        return out

    # ------------------------------------------------------------------ components
    def _mark_input(self, by_ref: dict[str, Component]) -> None:
        """Add our properties to every input component; matched ones get the package's."""
        join, refs = self.plan.join, self.plan.refs
        pkg_refs = package_refs(self.report)
        os_comp = by_ref.get(os_ref(self.report))
        root = self.input.metadata.component
        if root is not None:
            _strip(root)
        for i, comp in enumerate(walk_components(self.input)):
            _strip(comp)
            match = join.matches.get(i)
            if match is not None:
                theirs = by_ref.get(pkg_refs[match.package])
                props = [
                    *(_ns_props(theirs) if theirs is not None else []),
                    *_bsi_props(theirs, comp),
                    prop("observed", "true"),
                    prop("join", MATCHED),
                    prop("join:method", match.method),
                    prop("package:id", match.package),
                    *self.insights.properties(match.package),
                ]
                _add(comp, props)
                if str(comp.bom_ref) != refs.get(pkg_refs[match.package]):
                    comp.properties.add(prop("join:duplicateOf", refs[pkg_refs[match.package]]))
            elif i in join.os_components:
                props = [prop("observed", "true"), prop("join", MATCHED), prop("join:method", "os")]
                _add(comp, [*(_ns_props(os_comp) if os_comp is not None else []), *props])
            else:
                _add(comp, [prop("observed", "false"), prop("join", ONLY_IN_INPUT)])

    def _mark_ours(self) -> list[Component]:
        """Our components that no input component replaces, renamed and marked."""
        pkg_of = {ref: pkg.id for pkg, ref in package_instances(self.report)}
        claimed = {m.package for m in self.plan.join.matches.values()}
        kept: list[Component] = []
        for comp in self.ours.components:
            ref = str(comp.bom_ref)
            if ref in self.plan.replaced:
                continue
            pkg = pkg_of.get(ref)
            props = [prop("observed", "true")]
            if pkg is not None:
                props.append(prop("join", MATCHED if pkg in claimed else ONLY_IN_SCAN))
                props += self.insights.properties(pkg)
            else:
                props.append(prop("join", ONLY_IN_SCAN))
            _add(comp, props)
            self._rename(comp)
            kept.append(comp)
        return kept

    def _rename(self, node: Component | CdxService | CdxVulnerability) -> None:
        ref = str(node.bom_ref)
        node.bom_ref.value = self.plan.refs.get(ref, ref)

    # ------------------------------------------------------------------ graph
    def _dependencies(self, out: Bom, edges: list[tuple[str, list[str]]]) -> None:
        """Our edges (mapped to the enriched refs) plus the input's, dangling ones dropped."""
        nodes: dict[str, Component | CdxService] = {}
        if out.metadata.component is not None:
            nodes[str(out.metadata.component.bom_ref)] = out.metadata.component
        for c in walk_components(out):
            nodes.setdefault(str(c.bom_ref), c)
        for s in walk_services(out):
            nodes.setdefault(str(s.bom_ref), s)
        refs = self.plan.refs
        mapped = [(refs.get(a, a), [refs.get(b, b) for b in bs]) for a, bs in edges]
        mapped += [
            (str(d.ref), [str(x.ref) for x in d.dependencies]) for d in self.input.dependencies
        ]
        graph = DependencyGraph()
        for a, bs in mapped:
            if a not in nodes:
                self.dropped_edges += max(1, len(bs))
                continue
            targets = [nodes[b] for b in bs if b in nodes and b != a]
            self.dropped_edges += sum(1 for b in bs if b not in nodes)
            graph.add(nodes[a], targets)
        graph.install(out)

    # ------------------------------------------------------------------ metadata
    def _metadata(self, root: Component | None) -> BomMetaData:
        ours, theirs = self.ours.metadata, self.input.metadata
        tools: dict[tuple[str, str, str], Component] = {}
        for tool in [*ours.tools.components, *_tool_components(theirs.tools)]:
            tools.setdefault((tool.group or "", tool.name, tool.version or ""), tool)
        props = [p for p in theirs.properties if not p.name.startswith(_STALE)]
        return BomMetaData(
            timestamp=ours.timestamp,
            tools=ToolRepository(components=tools.values(), services=list(theirs.tools.services)),
            component=root,
            supplier=theirs.supplier,
            manufacturer=theirs.manufacturer,
            authors=theirs.authors,
            licenses=theirs.licenses,
            lifecycles=[*ours.lifecycles, *theirs.lifecycles],
            properties=[*ours.properties, *props],
        )

    def _summary_props(self) -> list[Property]:
        s = self.plan.join.summary
        props = [
            prop("enrich:input", self.source.label),
            prop("enrich:matched", s.matched),
            prop("enrich:only-in-input", s.only_in_input),
            prop("enrich:only-in-scan", s.only_in_scan),
        ]
        props += [prop(f"enrich:method:{m}", n) for m, n in sorted(s.by_method.items())]
        if self.dropped_edges:
            props.append(prop("enrich:dropped-dependencies", self.dropped_edges))
        return props

    def _input_reference(self) -> ExternalReference:
        """``bom`` reference to the input: a BOM-Link when it has a serial number."""
        src = self.source
        url: XsUri | None = None
        if src.format == "CycloneDX" and src.identity and src.identity.startswith("urn:uuid:"):
            try:
                serial = uuid.UUID(src.identity[9:])
                url = XsUri(f"urn:cdx:{serial}/{src.version or 1}")
            except ValueError:
                url = None
        elif src.identity:
            url = safe_url(src.identity)
        if url is None:  # no usable identity: point at the input file by name
            url = XsUri(quote(src.name or "input.json", safe="._-"))
        return ExternalReference(
            type=ExternalReferenceType.BOM,
            url=url,
            comment=f"Input SBOM ({src.label}) enriched by Startup-SBOM",
            hashes=[
                HashType(alg=HashAlgorithm.SHA_256, content=src.sha256),
                HashType(alg=HashAlgorithm.SHA_512, content=src.sha512),
            ],
        )


# --------------------------------------------------------------------------- helpers
def _input_refs(bom: Bom) -> set[str]:
    """Every bom-ref the input uses (all must stay unique in the output)."""
    nodes: list[Component | CdxService | CdxVulnerability] = []
    if bom.metadata.component is not None:
        nodes.append(bom.metadata.component)
    nodes += [*walk_components(bom), *walk_services(bom), *bom.vulnerabilities]
    nodes += [*bom.metadata.tools.components, *bom.metadata.tools.services]
    return {str(n.bom_ref) for n in nodes if n.bom_ref.value}


def _strip(comp: Component) -> None:
    """Remove ``startup-sbom:`` properties left by an earlier enrichment."""
    stale = [
        p for p in comp.properties if p.name.startswith(_STALE) and not p.name.startswith(_KEEP)
    ]
    for p in stale:
        comp.properties.remove(p)


def _ns_props(comp: Component | None) -> list[Property]:
    """Our ``startup-sbom:`` properties of ``comp``."""
    if comp is None:
        return []
    return [p for p in comp.properties if p.name.startswith(_STALE)]


def _bsi_props(ours: Component | None, theirs: Component) -> list[Property]:
    """Our BSI properties, unless the input already states that property."""
    if ours is None:
        return []
    have = {p.name for p in theirs.properties}
    return [p for p in ours.properties if p.name.startswith("bsi:") and p.name not in have]


def _add(comp: Component, props: Iterable[Property]) -> None:
    comp.properties.update(props)


def _tool_components(tools: ToolRepository) -> list[Component]:
    """Input tools as components (legacy ``tools`` entries converted)."""
    legacy = [
        Component(
            type=ComponentType.APPLICATION,
            group=t.vendor,
            name=t.name,
            version=t.version,
            hashes=t.hashes,
            external_references=t.external_references,
        )
        for t in tools.tools
        if t.name
    ]
    return [*tools.components, *legacy]


def _new_vulnerabilities(
    theirs: Iterable[CdxVulnerability], ours: list[CdxVulnerability]
) -> list[CdxVulnerability]:
    """Input vulnerabilities that ours do not already state for the same components."""
    known: set[tuple[str, str]] = set()
    for v in ours:
        ids = {v.id or ""} | {r.id or "" for r in v.references}
        for target in v.affects:
            known.update((i, target.ref) for i in ids if i)
    out = []
    for v in theirs:
        targets = [t.ref for t in v.affects]
        if v.id and targets and all((v.id, t) in known for t in targets):
            continue
        out.append(v)
    return out
