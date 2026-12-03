"""Result cache: native reports of earlier scans, so an unchanged image is only re-matched.

A scan with ``--result-cache`` looks up the report of an earlier scan of the same
content.  On a hit the inventory stages are skipped and the stored inventory is
re-matched (:func:`startup_sbom.pipeline.rematch`), so new advisories, EPSS and
KEV data still apply.  On a miss the full scan runs and its report is stored.

Layout::

    <cache_dir>/results/<key[:2]>/<key>.json     native report, owner-only (0600)

``key`` is the SHA-256 of the target's content digest, the tool version and the hash
of the options that shape the inventory (:meth:`ScanOptions.inventory_key`).
Matching options are not part of the key: a rematch applies the current ones.
Entries unused for :data:`MAX_AGE` seconds, and the oldest beyond
:data:`MAX_ENTRIES`, are pruned whenever a report is stored.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import re
import stat
import time
from pathlib import Path

from startup_sbom import __version__
from startup_sbom.context import ScanOptions
from startup_sbom.errors import StartupSBOMError
from startup_sbom.models import Report
from startup_sbom.net import default_cache_dir

log = logging.getLogger(__name__)

RESULTS_DIR = "results"
MAX_AGE = 30 * 86400.0
MAX_ENTRIES = 512
_ENTRY = re.compile(r"[0-9a-f]{64}\.json")
_KEY = re.compile(r"[0-9a-f]{64}")


class ResultCache:
    """Stored native reports under ``root``, keyed by content, tool version and options."""

    def __init__(self, root: Path) -> None:
        self.root = root

    @classmethod
    def under(cls, cache_dir: Path | None) -> ResultCache:
        """The cache inside ``cache_dir`` (default: the per-user startup-sbom cache)."""
        return cls((cache_dir or default_cache_dir()) / RESULTS_DIR)

    @staticmethod
    def key(kind: str, digest: str | None, options: ScanOptions) -> str | None:
        """Cache key of a target of ``kind`` with content ``digest`` (``None``: no digest).

        ``kind`` (the target scheme) is part of the key because the same file reads
        differently as ``tar:`` (a flat rootfs) and as ``docker-archive:`` (an image).
        """
        if not digest:
            return None
        parts = (kind, digest, __version__, options.inventory_key())
        return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()

    def path(self, key: str) -> Path:
        if not _KEY.fullmatch(key):
            raise ValueError(f"not a result-cache key: {key!r}")
        return self.root / key[:2] / f"{key}.json"

    def load(self, key: str) -> Report | None:
        """The stored report for ``key``, or ``None`` when absent or unusable."""
        from startup_sbom.report.native import load_report

        path = self.path(key)
        if not path.is_file():
            return None
        try:
            report = load_report(path)
        except StartupSBOMError as exc:
            log.info("result cache: ignoring %s: %s", path.name, exc)
            return None
        inventory = report.inventory
        if inventory is None or inventory.tool_version != __version__:
            log.info("result cache: ignoring %s: no inventory of this version", path.name)
            return None
        with contextlib.suppress(OSError):
            os.utime(path)  # pruning goes by last use
        return report

    def store(self, key: str, report: Report) -> Path | None:
        """Store ``report`` under ``key``; a failure is logged and never raised."""
        from startup_sbom.report.writer import atomic_write, render

        if report.inventory is None:
            return None
        path = self.path(key)
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.parent.mkdir(mode=0o700, exist_ok=True)
            atomic_write(path, render(report, "json"))
        except (StartupSBOMError, OSError) as exc:
            log.warning("result cache: could not store the report: %s", exc)
            return None
        self.prune()
        return path

    def entries(self) -> list[tuple[float, Path]]:
        """``(last use, path)`` of every stored report, oldest first."""
        out: list[tuple[float, Path]] = []
        try:
            shards = [d for d in self.root.iterdir() if d.is_dir() and not d.is_symlink()]
        except OSError:
            return out
        for shard in shards:
            try:
                names = os.listdir(shard)
            except OSError:
                continue
            for name in names:
                if not _ENTRY.fullmatch(name):
                    continue
                path = shard / name
                try:
                    st = path.lstat()
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    out.append((st.st_mtime, path))
        out.sort()
        return out

    def prune(self, now: float | None = None) -> int:
        """Delete reports unused for :data:`MAX_AGE` and the oldest beyond :data:`MAX_ENTRIES`."""
        now = time.time() if now is None else now
        entries = self.entries()
        doomed = [p for t, p in entries if now - t > MAX_AGE]
        kept = [p for t, p in entries if now - t <= MAX_AGE]
        doomed += kept[: max(0, len(kept) - MAX_ENTRIES)]
        removed = 0
        for path in doomed:
            try:
                path.unlink()
                removed += 1
            except OSError:
                continue
        return removed
