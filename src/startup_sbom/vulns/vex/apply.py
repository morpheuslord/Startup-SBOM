"""Apply VEX statements to matched vulnerabilities.

Precedence and safety rules (see ``Docs/vulnerabilities-and-threats.md``):

* operator VEX (``--vex``) overrides vendor VEX; every matching statement is cited
  in ``Vulnerability.vex`` whether or not it decided the status;
* within one origin the newest statement wins, and on a tie the most conservative
  status (affected > under_investigation > fixed > not_affected);
* vendor statements only ever lower a match (``not_affected`` / ``fixed``); their
  ``affected`` and ``under_investigation`` statements are citations;
* a vendor ``not_affected`` / ``fixed`` for a CVE in CISA KEV is refused: the match
  stays actionable and a warning says so.  Operator VEX is applied, with a warning.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime

from startup_sbom.context import ScanContext
from startup_sbom.models import Package, VexClaim, VexOrigin, Vulnerability, VulnStatus
from startup_sbom.vulns.vex.feeds import VENDOR_FEEDS, VendorVexFeed
from startup_sbom.vulns.vex.statements import PurlMatcher, VexProduct, VexStatement

#: Conservative order: a higher rank wins a tie between equally new statements.
_CAUTION = {
    VulnStatus.NOT_AFFECTED: 0,
    VulnStatus.FIXED: 1,
    VulnStatus.UNDER_INVESTIGATION: 2,
    VulnStatus.AFFECTED: 3,
}
_DOWNGRADES = frozenset({VulnStatus.NOT_AFFECTED, VulnStatus.FIXED})
_STILL_AFFECTED = frozenset(
    {VulnStatus.AFFECTED, VulnStatus.NO_FIX_AVAILABLE, VulnStatus.WILL_NOT_FIX}
)
_EPOCH = datetime.min.replace(tzinfo=UTC)


def _when(stamp: str | None) -> datetime:
    if not stamp:
        return _EPOCH
    try:
        dt = datetime.fromisoformat(stamp.strip().replace("Z", "+00:00"))
    except ValueError:
        return _EPOCH
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


class VexApplier:
    """Matches statements to (vulnerability, package) pairs and decides the status."""

    def __init__(
        self,
        ctx: ScanContext,
        packages: Iterable[Package],
        statements: Iterable[VexStatement],
        feeds: Mapping[str, VendorVexFeed] = VENDOR_FEEDS,
    ) -> None:
        self.ctx = ctx
        self.feeds = feeds
        self.packages = {p.id: p for p in packages}
        self.by_id: dict[str, list[VexStatement]] = defaultdict(list)
        for stmt in statements:
            for ident in stmt.ids:
                self.by_id[ident].append(stmt)
        self.changed = 0

    def apply(self, vulns: list[Vulnerability]) -> list[Vulnerability]:
        """``vulns`` with VEX citations attached and statuses decided."""
        return [self._one(v) for v in vulns]

    # -- matching ---------------------------------------------------------------
    def _candidates(self, v: Vulnerability) -> list[VexStatement]:
        seen: dict[int, VexStatement] = {}
        for ident in {v.id, *v.aliases, *v.advisories}:
            for stmt in self.by_id.get(ident.upper(), []):
                seen.setdefault(id(stmt), stmt)
        return list(seen.values())

    def _product(self, stmt: VexStatement, pkg: Package) -> VexProduct | None:
        """The first product of ``stmt`` that names ``pkg`` on this system."""
        feed = self.feeds.get(stmt.vendor or "")
        for product in stmt.products:
            if product.purl is None:
                continue
            scoped = product.platform_cpe is not None and feed is not None
            if (
                feed is not None
                and product.platform_cpe is not None
                and not feed.platform_matches(product.platform_cpe, self.ctx.os)
            ):
                continue
            # a vendor statement must be scoped to a platform this system is
            if stmt.origin is VexOrigin.VENDOR and not scoped:
                continue
            if PurlMatcher.matches(product.purl, pkg, platform_scoped=scoped):
                return product
        return None

    # -- deciding ---------------------------------------------------------------
    @staticmethod
    def _winner(found: list[tuple[VexStatement, VexClaim]]) -> tuple[VexStatement, VexClaim]:
        return max(found, key=lambda f: (_when(f[0].timestamp), _CAUTION[f[0].status]))

    def _one(self, v: Vulnerability) -> Vulnerability:
        pkg = self.packages.get(v.package)
        if pkg is None:
            return v
        found: list[tuple[VexStatement, VexClaim]] = []
        for stmt in self._candidates(v):
            product = self._product(stmt, pkg)
            if product is not None:
                found.append((stmt, self._cite(stmt, product)))
        if not found:
            return v
        users = [f for f in found if f[0].origin is VexOrigin.USER]
        decider, chosen = self._winner(users or found)
        status = self._status(v, decider)
        if status != v.status and decider.origin is VexOrigin.VENDOR and v.kev is not None:
            chosen = self._unapplied(chosen, "not applied: the CVE is in CISA KEV")
            self.ctx.warn(
                f"vex: {decider.author or 'vendor'} marks {v.id} {decider.status.value} for"
                f" {v.package_name}, but it is in CISA KEV; the finding stays actionable"
            )
            status = v.status
        elif status != v.status and v.kev is not None and status in _DOWNGRADES:
            self.ctx.warn(
                f"vex: operator VEX marks KEV-listed {v.id} {decider.status.value} for"
                f" {v.package_name}"
            )
        claims = [chosen]
        for stmt, claim in found:
            if stmt is decider:
                continue
            why = (
                "overridden by operator VEX"
                if users and stmt.origin is VexOrigin.VENDOR
                else "superseded by a newer or more conservative statement"
            )
            claims.append(self._unapplied(claim, why))
        update: dict[str, object] = {"vex": claims}
        if status != v.status:
            update |= {"status": status, "status_before_vex": v.status}
            self.changed += 1
        return v.model_copy(update=update)

    @staticmethod
    def _unapplied(claim: VexClaim, why: str) -> VexClaim:
        note = f"{why}; {claim.note}" if claim.note else why
        return claim.model_copy(update={"applied": False, "note": note})

    def _cite(self, stmt: VexStatement, product: VexProduct) -> VexClaim:
        claim = stmt.claim(product)
        feed = self.feeds.get(stmt.vendor or "")
        if (
            stmt.origin is VexOrigin.VENDOR
            and feed is not None
            and self.ctx.os.id not in feed.native_ids
        ):
            os = f"{self.ctx.os.id} {self.ctx.os.version_id or ''}".strip()
            claim = claim.model_copy(
                update={"note": f"{feed.label} statement matched on the rebuild {os}"}
            )
        return claim

    @staticmethod
    def _status(v: Vulnerability, stmt: VexStatement) -> VulnStatus:
        if stmt.status in _DOWNGRADES:
            return stmt.status
        if stmt.origin is VexOrigin.VENDOR:
            return v.status  # vendor affected / under investigation: a citation only
        if stmt.status is VulnStatus.AFFECTED and v.status in _STILL_AFFECTED:
            return v.status  # keep the more specific affected state (no fix, will not fix)
        return stmt.status
