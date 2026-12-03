"""Vendor VEX feeds: per-CVE CSAF 2.0 VEX documents published by distribution vendors.

Red Hat and SUSE publish one CSAF VEX JSON file per CVE in a directory that also
holds ``changes.csv`` (every document path with its last change time), ``index.txt``
and ``deletions.csv``.  A scan reads ``changes.csv`` once, fetches only the documents
for the CVEs it matched and caches each one keyed by its change time, so a changed
document is fetched again and an unchanged one never is.  ``startup-sbom db update``
refreshes the index and every document already held in the cache; offline scans use
whatever the cache holds.
"""

from __future__ import annotations

import csv
import io
import logging
import re
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from startup_sbom.context import ScanContext
from startup_sbom.errors import NetworkError, ParseError
from startup_sbom.models import OSInfo, VexOrigin
from startup_sbom.net import HttpClient
from startup_sbom.vulns.nvd import parse_cpe
from startup_sbom.vulns.vex.documents import VexDocument
from startup_sbom.vulns.vex.statements import VexStatement

log = logging.getLogger(__name__)

INDEX_TTL = 24 * 3600.0
_DOC_PATH = re.compile(r"^\d{4}/(cve-\d{4}-\d{4,})\.json$")
_UNSET = ("*", "-", "")


@dataclass(slots=True)
class FeedIndex:
    """``changes.csv`` of a feed: CVE id -> document path -> last change time."""

    paths: dict[str, str] = field(default_factory=dict)  # "CVE-2024-3094" -> "2024/cve-...json"
    changed: dict[str, str] = field(default_factory=dict)  # path -> change timestamp

    @classmethod
    def parse(cls, data: bytes) -> FeedIndex:
        """Parse ``changes.csv``; rows that are not a plain per-CVE path are skipped."""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise NetworkError("vendor VEX: changes.csv is not UTF-8") from exc
        index = cls()
        for row in csv.reader(io.StringIO(text)):
            if len(row) < 2:
                continue
            path, stamp = row[0].strip(), row[1].strip()
            m = _DOC_PATH.match(path)
            if m is None or not stamp:
                continue
            cve = m.group(1).upper()
            # the newest change wins when a CVE moved between year directories
            if cve not in index.paths or stamp > index.changed[index.paths[cve]]:
                index.paths[cve] = path
                index.changed[path] = stamp
        if not index.paths:
            raise NetworkError("vendor VEX: changes.csv lists no documents")
        return index


class VendorVexFeed(ABC):
    """A vendor's CSAF VEX directory and how its platform CPEs map to installed systems."""

    key: str  # "redhat"
    label: str  # "Red Hat"
    base_url: str  # directory URL ending in "/"
    os_ids: frozenset[str]  # os-release IDs the feed's statements apply to
    native_ids: frozenset[str]  # IDs of the vendor's own distribution (others are rebuilds)
    max_workers = 8

    def applies_to(self, os: OSInfo) -> bool:
        return os.id in self.os_ids

    @abstractmethod
    def platform_matches(self, cpe: str, os: OSInfo) -> bool:
        """Whether the platform CPE of a CSAF relationship describes ``os``."""

    @property
    def name(self) -> str:
        return f"{self.key}-vex"

    @property
    def index_url(self) -> str:
        return self.base_url + "changes.csv"

    def index(self, http: HttpClient, *, force: bool = False) -> FeedIndex:
        """The cached ``changes.csv`` (24 h), or a fresh copy."""
        resp = http.get(self.index_url, ttl=0.0 if force else INDEX_TTL)
        return FeedIndex.parse(resp.content)

    def fetch(self, http: HttpClient, path: str, changed: str) -> VexDocument:
        """One document, cached under its change time."""
        url = self.base_url + path
        resp = http.get(url, ttl=float("inf"), cache_key=f"{self.name}:{path}@{changed}")
        return VexDocument.parse(resp.content, source=url, origin=VexOrigin.VENDOR, vendor=self.key)

    def documents(
        self, http: HttpClient, index: FeedIndex, cves: Iterable[str]
    ) -> tuple[list[VexDocument], list[str]]:
        """Documents for ``cves`` the vendor publishes; returns ``(documents, failed)``."""
        wanted = sorted({index.paths[c] for c in cves if c in index.paths})
        docs: list[VexDocument] = []
        failed: list[str] = []
        if not wanted:
            return docs, failed
        if not http.offline:
            _ = http.client  # create the shared client before worker threads race
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(self.fetch, http, p, index.changed[p]): p for p in wanted}
            for fut in as_completed(futures):
                try:
                    docs.append(fut.result())
                except (NetworkError, ParseError) as exc:
                    log.debug("%s: %s failed: %s", self.name, futures[fut], exc)
                    failed.append(futures[fut])
        held = self._held(http)
        held.update({p: index.changed[p] for p in wanted if p not in failed})
        http.cache_put_json(self.name, "held", held)
        docs.sort(key=lambda d: d.source)
        return docs, sorted(failed)

    def statements(
        self, ctx: ScanContext, http: HttpClient, cves: Iterable[str]
    ) -> list[VexStatement]:
        """Vendor statements for ``cves``; every gap becomes a coverage limitation."""
        cves = sorted(set(cves))
        if not cves:
            return []
        try:
            index = self.index(http)
        except NetworkError as exc:
            ctx.warn(f"{self.name}: {self.label} VEX index unavailable: {exc}")
            ctx.limit(
                f"vendor VEX ({self.label}) not applied: its index is not available"
                + (" in the offline cache" if http.offline else "")
                + "; run `startup-sbom db update` online first"
            )
            return []
        docs, failed = self.documents(http, index, cves)
        if failed:
            ctx.limit(
                f"vendor VEX ({self.label}): {len(failed)} of {len(failed) + len(docs)} documents"
                " could not be retrieved"
                + (" from the offline cache" if http.offline else "")
                + "; those CVEs keep the matcher's status"
            )
        return [s for d in docs for s in d.statements]

    # -- db update / db status -------------------------------------------------
    def _held(self, http: HttpClient) -> dict[str, str]:
        held = http.cache_get_json(self.name, "held", float("inf"))
        if not isinstance(held, dict):
            return {}
        return {k: v for k, v in held.items() if isinstance(k, str) and isinstance(v, str)}

    def sync(self, http: HttpClient) -> str:
        """Refresh the index and every held document that changed since it was cached."""
        try:
            index = self.index(http, force=True)
        except NetworkError as exc:
            return f"error: {exc}"
        held = self._held(http)
        gone = [p for p in held if p not in index.changed]
        stale = [p for p, stamp in held.items() if p in index.changed and index.changed[p] != stamp]
        failed: list[str] = []
        for path in stale:
            try:
                self.fetch(http, path, index.changed[path])
                held[path] = index.changed[path]
            except (NetworkError, ParseError):
                failed.append(path)
        for path in gone:
            held.pop(path, None)
        http.cache_put_json(self.name, "held", held)
        line = f"ok: index of {len(index.paths)} CVEs, {len(held)} documents cached"
        line += f", {len(stale) - len(failed)} refreshed"
        if gone:
            line += f", {len(gone)} withdrawn"
        if failed:
            line += f", {len(failed)} failed"
        return line

    def status(self, view: HttpClient) -> str:
        """What the cache holds (``view`` must be an offline client)."""
        try:
            resp = view.get(self.index_url, ttl=INDEX_TTL)
            index = FeedIndex.parse(resp.content)
        except NetworkError:
            return "missing"
        line = f"cached: index of {len(index.paths)} CVEs, {len(self._held(view))} documents"
        return line + (" (stale)" if resp.stale else "")


def _major(version: str | None) -> str:
    return (version or "").split(".")[0]


class RedHatVexFeed(VendorVexFeed):
    """Red Hat Product Security CSAF VEX (one file per CVE, all Red Hat products)."""

    key = "redhat"
    label = "Red Hat"
    base_url = "https://security.access.redhat.com/data/csaf/v2/vex/"
    # Rocky Linux and AlmaLinux rebuild RHEL from the same sources and package names.
    os_ids = frozenset({"rhel", "rocky", "almalinux"})
    native_ids = frozenset({"rhel"})
    _MAINLINE = frozenset({"enterprise_linux", "rhel_els"})
    _MINOR_STREAMS = frozenset(
        {"rhel_eus", "rhel_e4s", "rhel_aus", "rhel_tus", "rhel_eus_long_life"}
    )

    def platform_matches(self, cpe: str, os: OSInfo) -> bool:
        c = parse_cpe(cpe, accept_uri=True)
        if c is None or c["vendor"] != "redhat" or not os.version_id:
            return False
        if c["product"] in self._MAINLINE:
            return _major(c["version"]) == _major(os.version_id)
        # extended-support streams only describe the exact minor release they cover
        return c["product"] in self._MINOR_STREAMS and c["version"] == os.version_id


class SuseVexFeed(VendorVexFeed):
    """SUSE CSAF VEX (SUSE Linux Enterprise and openSUSE)."""

    key = "suse"
    label = "SUSE"
    base_url = "https://ftp.suse.com/pub/projects/security/csaf-vex/"
    os_ids = frozenset(
        {"sles", "sles_sap", "sle-micro", "sl-micro", "opensuse-leap", "opensuse-tumbleweed"}
    )
    native_ids = os_ids

    def platform_matches(self, cpe: str, os: OSInfo) -> bool:
        c = parse_cpe(cpe, accept_uri=True)
        if c is None:
            return False
        if os.id == "opensuse-tumbleweed":
            return c["vendor"] == "opensuse" and c["product"] == "tumbleweed"
        if os.id == "opensuse-leap":
            return (c["vendor"], c["product"], c["version"]) == ("opensuse", "leap", os.version_id)
        if c["vendor"] != "suse" or not os.version_id:
            return False
        if c["version"] == os.version_id:  # SLE Micro 5.5, ...
            return True
        major, _, minor = os.version_id.partition(".")
        if c["version"] != major:
            return False
        update = c["update"]
        if minor in ("", "0"):
            return update in _UNSET or update == os.version_id
        return update in (f"sp{minor}", os.version_id)  # 15:sp6, or 16:16.0:server


VENDOR_FEEDS: Mapping[str, VendorVexFeed] = {
    feed.key: feed for feed in (RedHatVexFeed(), SuseVexFeed())
}


def feeds_for(ctx: ScanContext) -> list[VendorVexFeed]:
    """Vendor feeds to apply: ``--vendor-vex`` on/off, or by distribution when unset."""
    if ctx.options.vendor_vex is False:
        return []
    feeds = [f for f in VENDOR_FEEDS.values() if f.applies_to(ctx.os)]
    if not feeds and ctx.options.vendor_vex:
        ctx.limit(f"--vendor-vex: no vendor VEX feed covers {ctx.os.id}")
    return feeds
