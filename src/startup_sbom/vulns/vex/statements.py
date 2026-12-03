"""VEX statements in one shape, whatever document format they came from.

A statement names vulnerability ids (with aliases), products and a status.  Products
are package URLs, optionally scoped to a platform CPE (CSAF ``default_component_of``
relationships such as "openssl as a component of Red Hat Enterprise Linux 9").
:class:`PurlMatcher` decides whether a product purl names an installed package.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from packageurl import PackageURL

from startup_sbom.models import Package, VexClaim, VexOrigin, VulnStatus
from startup_sbom.vulns.normalize import truncate

#: Justification labels shared by OpenVEX and CSAF 2.0 flags.
JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)
#: The four VEX statuses, as report statuses.
VEX_STATUSES = frozenset(
    {
        VulnStatus.AFFECTED,
        VulnStatus.NOT_AFFECTED,
        VulnStatus.FIXED,
        VulnStatus.UNDER_INVESTIGATION,
    }
)
MAX_TEXT = 500


def vex_status(value: object) -> VulnStatus | None:
    """A VEX status string as :class:`VulnStatus` (``None`` when it is not one)."""
    try:
        status = VulnStatus(str(value).strip().lower())
    except ValueError:
        return None
    return status if status in VEX_STATUSES else None


def clip(value: object) -> str | None:
    """Untrusted free text from a VEX document, trimmed and size-capped."""
    if not isinstance(value, str) or not value.strip():
        return None
    return truncate(" ".join(value.split()), MAX_TEXT)


def parse_purl(value: object) -> PackageURL | None:
    """``value`` as a package URL, or ``None`` when it is not a valid one."""
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None
    try:
        return PackageURL.from_string(value.strip())
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class VexProduct:
    """A product a statement is about."""

    label: str  # the identifier as the document wrote it
    purl: PackageURL | None
    platform_cpe: str | None = None  # CSAF platform the component belongs to


@dataclass(frozen=True, slots=True)
class VexStatement:
    """One VEX statement about one vulnerability and one or more products."""

    vulnerability: str
    ids: frozenset[str]  # the vulnerability name and its aliases, upper-cased
    products: tuple[VexProduct, ...]
    status: VulnStatus
    origin: VexOrigin
    source: str
    author: str | None = None
    vendor: str | None = None  # vendor feed key ("redhat", "suse") for platform scoping
    justification: str | None = None
    statement: str | None = None
    action: str | None = None
    timestamp: str | None = None

    @staticmethod
    def id_set(names: Iterable[object]) -> frozenset[str]:
        return frozenset(n.strip().upper() for n in names if isinstance(n, str) and n.strip())

    def claim(self, product: VexProduct) -> VexClaim:
        """This statement as a report citation for ``product``."""
        return VexClaim(
            origin=self.origin,
            author=self.author,
            source=self.source,
            status=self.status,
            justification=self.justification,
            statement=self.statement,
            action=self.action,
            product=product.label,
            timestamp=self.timestamp,
        )


_PEP503 = re.compile(r"[-_.]+")
#: Informational qualifiers that never decide a match (``epoch`` is compared with the version).
_IGNORED_QUALIFIERS = frozenset({"distro", "upstream", "repository_url", "epoch", "download_url"})
_SOURCE_ARCHES = frozenset({"src", "source"})


class PurlMatcher:
    """Does a statement's product purl name this installed package?

    * type and name must match (PyPI names compared PEP 503-normalised);
    * the namespace must match unless the statement is scoped by a platform CPE, which
      is how a Red Hat statement applies to the same package on a RHEL rebuild;
    * no version in the statement means every version; otherwise it must be equal;
    * ``arch=src`` names the source package, so it matches every binary built from it;
    * any other qualifier the statement sets must be equal on the package.
    """

    @classmethod
    def matches(cls, want: PackageURL, pkg: Package, *, platform_scoped: bool = False) -> bool:
        have = parse_purl(pkg.purl or pkg.id)
        if have is None or want.type.lower() != have.type.lower():
            return False
        if (
            not platform_scoped
            and want.namespace
            and (want.namespace or "").lower() != (have.namespace or "").lower()
        ):
            return False
        wq = {k.lower(): str(v) for k, v in (want.qualifiers or {}).items()}
        hq = {k.lower(): str(v) for k, v in (have.qualifiers or {}).items()}
        source = wq.get("arch", "").lower() in _SOURCE_ARCHES
        if not cls._name_matches(want, have, pkg, source=source):
            return False
        if want.version and not cls._version_matches(want, wq, have, pkg, source=source):
            return False
        for key, value in wq.items():
            if key in _IGNORED_QUALIFIERS or (key == "arch" and source):
                continue
            if hq.get(key, pkg.arch if key == "arch" else None) != value:
                return False
        return True

    @staticmethod
    def _norm(ptype: str, name: str) -> str:
        return _PEP503.sub("-", name).lower() if ptype.lower() == "pypi" else name

    @classmethod
    def _name_matches(
        cls, want: PackageURL, have: PackageURL, pkg: Package, *, source: bool
    ) -> bool:
        wanted = cls._norm(want.type, want.name)
        if source:
            return wanted == (pkg.source_name or pkg.name)
        return wanted == cls._norm(have.type, have.name)

    @staticmethod
    def _version_matches(
        want: PackageURL, wq: dict[str, str], have: PackageURL, pkg: Package, *, source: bool
    ) -> bool:
        version = str(want.version)
        epoch = wq.get("epoch")
        if ":" in version and have.type.lower() == "rpm":
            epoch, version = version.split(":", 1)
        if epoch and epoch.strip() and pkg.epoch is not None and epoch.strip() != str(pkg.epoch):
            return False
        candidates = {have.version, pkg.version}
        if source and pkg.source_version:
            candidates.add(pkg.source_version)
        if pkg.epoch is not None:
            candidates |= {c.split(":", 1)[1] for c in list(candidates) if c and ":" in c}
        return version in candidates
