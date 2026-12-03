"""Local OSV mirror built from OSV's bulk exports, for offline and air-gapped scans.

OSV publishes one ``all.zip`` per base ecosystem on
``osv-vulnerabilities.storage.googleapis.com`` (``Debian/all.zip``, ``PyPI/all.zip``,
...).  ``startup-sbom db update --osv`` streams them into the HTTP cache, so they travel
inside an offline intel bundle like every other cached feed.

Offline, :class:`OsvMirror` answers the same questions as ``/v1/querybatch`` and
``/v1/vulns/{id}``: it looks a package up by name in a per-export index (built once and
cached) and keeps the records whose ``affected`` entry names the package in the queried
ecosystem and whose ranges cover the installed version, using the same local range
evaluation as the online path.  Records are read from the zip on demand.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import zipfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from startup_sbom.errors import NetworkError
from startup_sbom.models import PackageType
from startup_sbom.net import HttpClient
from startup_sbom.vulns.osv import OsvQuery, entry_affects, norm_name
from startup_sbom.vulns.versions import ecosystem_package_type

log = logging.getLogger(__name__)

BULK_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
BULK_TTL = 20 * 3600.0
INDEX_NS = "osv-index"
MAX_RECORD_BYTES = 16 * 1024 * 1024

#: Base ecosystems the scanner queries (``distro.py`` plus the language map in ``osv.py``).
SUPPORTED: tuple[str, ...] = (
    "AlmaLinux",
    "Alpaquita",
    "Alpine",
    "Azure Linux",
    "Chainguard",
    "Debian",
    "MinimOS",
    "Red Hat",
    "Rocky Linux",
    "SUSE",
    "Ubuntu",
    "Wolfi",
    "openEuler",
    "openSUSE",
    "Go",
    "Maven",
    "PyPI",
    "crates.io",
    "npm",
)

#: Exports whose licence allows redistribution in the published bundle (NOTICE.md).
#: Chainguard/Wolfi are CC-BY-NC-ND and Alpaquita states no licence, so they are only
#: ever fetched on the user's own machine.
REDISTRIBUTABLE: tuple[str, ...] = tuple(
    e for e in SUPPORTED if e not in {"Chainguard", "Wolfi", "Alpaquita"}
)


def bulk_name(ecosystem: str) -> str:
    """The bulk-export directory holding ``ecosystem`` (``Debian:12`` -> ``Debian``)."""
    return ecosystem.split(":", 1)[0]


def parse_selection(value: str) -> list[str]:
    """``all`` / ``redistributable`` / a comma list -> base ecosystem names (validated)."""
    wanted = [v.strip() for v in value.split(",") if v.strip()]
    out: list[str] = []
    for item in wanted:
        if item == "all":
            out.extend(SUPPORTED)
        elif item == "redistributable":
            out.extend(REDISTRIBUTABLE)
        else:
            match = next((e for e in SUPPORTED if e.lower() == item.lower()), None)
            if match is None:
                raise ValueError(
                    f"unknown OSV ecosystem {item!r} (choose from all, redistributable, "
                    + ", ".join(SUPPORTED)
                    + ")"
                )
            out.append(match)
    return list(dict.fromkeys(out))


class OsvMirror:
    """Bulk-export backed stand-in for the OSV API (read side is offline-safe)."""

    def __init__(self, http: HttpClient) -> None:
        self.http = http
        # reading never opens a socket, even when the scan itself is online
        self._reader = http if http.offline else HttpClient(offline=True, cache_dir=http.cache_dir)
        self._lock = threading.Lock()
        self._zips: dict[str, zipfile.ZipFile | None] = {}
        self._indexes: dict[str, dict[str, list[str]]] = {}
        self._records: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ fetching
    @staticmethod
    def url(bulk: str) -> str:
        return BULK_URL.format(eco=quote(bulk, safe=""))

    def update(self, bulk: str) -> str:
        """Download (or revalidate) one export and index it; returns a status line."""
        path, stale = self.http.download(self.url(bulk), ttl=0.0)
        index = self._index(bulk, path)
        records = len({m for members in index.values() for m in members})
        return (
            f"{'stale: ' if stale else 'ok: '}{records} records, {path.stat().st_size / 1e6:.1f} MB"
        )

    def status(self) -> dict[str, str]:
        """What the cache holds per supported export, without touching the network."""
        out: dict[str, str] = {}
        for bulk in SUPPORTED:
            meta = self._reader.cache_meta(self.url(bulk))
            if meta is None:
                continue
            fetched = datetime.fromtimestamp(float(meta.get("fetched", 0)), UTC)
            age = time.time() - fetched.timestamp()
            out[bulk] = f"cached {fetched:%Y-%m-%d %H:%M} UTC" + (
                " (stale)" if age > BULK_TTL else ""
            )
        return out

    # ------------------------------------------------------------------ reading
    def _zip(self, bulk: str) -> zipfile.ZipFile | None:
        with self._lock:
            if bulk not in self._zips:
                self._zips[bulk] = None
                try:
                    path, stale = self._reader.download(self.url(bulk), ttl=BULK_TTL)
                    if stale:
                        log.info("osv mirror: %s export is older than a day", bulk)
                    self._zips[bulk] = zipfile.ZipFile(path)
                    self._indexes[bulk] = self._index(bulk, path)
                except (NetworkError, OSError, zipfile.BadZipFile, ValueError) as exc:
                    log.info("osv mirror: %s unavailable: %s", bulk, exc)
                    self._zips[bulk] = None
            return self._zips[bulk]

    def covers(self, ecosystem: str) -> bool:
        """Whether a usable export for ``ecosystem`` is cached."""
        return self._zip(bulk_name(ecosystem)) is not None

    def _index(self, bulk: str, path: Path) -> dict[str, list[str]]:
        """``{normalised package name: [zip member, ...]}``, cached per export version."""
        meta = self._reader.cache_meta(self.url(bulk)) or {}
        version = meta.get("etag") or meta.get("last_modified") or meta.get("fetched")
        key = f"{bulk}@{path.stat().st_size}:{version}"
        cached = self._reader.cache_get_json(INDEX_NS, key, float("inf"))
        if isinstance(cached, dict):
            return {str(k): [str(m) for m in v] for k, v in cached.items() if isinstance(v, list)}
        index: dict[str, list[str]] = {}
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                record = _load_member(zf, info)
                if record is None:
                    continue
                names = {
                    norm_name(bulk, str(e["package"].get("name", "")))
                    for e in record.get("affected") or []
                    if isinstance(e, dict) and isinstance(e.get("package"), dict)
                }
                for name in names - {""}:
                    index.setdefault(name, []).append(info.filename)
        self._reader.cache_put_json(INDEX_NS, key, index)
        return index

    def _record(self, bulk: str, member: str) -> dict[str, Any] | None:
        zf = self._zip(bulk)
        if zf is None:
            return None
        with self._lock:
            try:
                info = zf.getinfo(member)
            except KeyError:
                return None
            return _load_member(zf, info)

    def query(self, queries: Iterable[OsvQuery]) -> dict[OsvQuery, list[tuple[str, str]]]:
        """``(id, modified)`` refs per query, for the queries this mirror covers."""
        out: dict[OsvQuery, list[tuple[str, str]]] = {}
        for q in queries:
            bulk = bulk_name(q.ecosystem)
            if self._zip(bulk) is None:
                continue
            ptype = ecosystem_package_type(q.ecosystem) or PackageType.GENERIC
            refs: set[tuple[str, str]] = set()
            for member in self._indexes.get(bulk, {}).get(norm_name(bulk, q.name), []):
                record = self._record(bulk, member)
                if record is None or record.get("withdrawn"):
                    continue
                if _affects(record, q, ptype):
                    vid = str(record["id"])
                    refs.add((vid, str(record.get("modified", ""))))
                    self._records[vid] = record
            out[q] = sorted(refs)
        return out

    def record(self, vid: str) -> dict[str, Any] | None:
        """A record seen by :meth:`query` (or looked up in the cached exports)."""
        if vid in self._records:
            return self._records[vid]
        for bulk, zf in list(self._zips.items()):
            if zf is not None and (record := self._record(bulk, f"{vid}.json")) is not None:
                return record
        return None


def _load_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> dict[str, Any] | None:
    if info.is_dir() or not info.filename.endswith(".json") or info.file_size > MAX_RECORD_BYTES:
        return None
    try:
        record = json.loads(zf.read(info))
    except (ValueError, OSError, zipfile.BadZipFile, NotImplementedError):
        return None
    if not isinstance(record, dict) or not isinstance(record.get("id"), str):
        return None
    return record


def _affects(record: dict[str, Any], q: OsvQuery, ptype: PackageType) -> bool:
    """What ``/v1/querybatch`` decides server-side: package, ecosystem and version match."""
    name = norm_name(q.ecosystem, q.name)
    for entry in record.get("affected") or []:
        if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
            continue
        eco = str(entry["package"].get("ecosystem", ""))
        if not (eco == q.ecosystem or eco.startswith(q.ecosystem + ":")):
            continue
        if norm_name(q.ecosystem, str(entry["package"].get("name", ""))) != name:
            continue
        if entry_affects(entry, q.version, ptype)[0]:
            return True
    return False
