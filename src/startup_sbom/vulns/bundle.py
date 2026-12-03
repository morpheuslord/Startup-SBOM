"""Offline intel bundles: carry a populated cache into an air gap.

``startup-sbom db export --bundle intel.tar.zst`` packs the cache into a zstd tarball;
``startup-sbom db import intel.tar.zst`` verifies it and unpacks it into the cache of
the offline machine.  Whatever the cache holds is carried generically (KEV, EPSS, OSV
bulk exports and their indexes, endoflife.date, vendor VEX, past OSV answers): every
cached feed lives under ``<cache>/http``, keyed by URL, with metadata naming its source.

Layout: ``manifest.json`` first (format, creation time, tool version, per-source counts
and a SHA-256 and size for every file), then ``cache/<relative path>`` regular files.

Import treats the archive as untrusted: only regular files with plain relative names
that the manifest lists are accepted, sizes and digests must match, nothing is written
outside the cache, and files are staged and only moved into place once the whole bundle
has verified.  Authenticity comes from the Sigstore attestation of the published bundle
(``gh attestation verify``) or a digest pinned with ``--sha256``.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from startup_sbom import __version__
from startup_sbom.errors import BundleError
from startup_sbom.sources.compression import ZSTD, open_decompressor, zstd_module

FORMAT = "startup-sbom-intel-bundle"
FORMAT_VERSION = 1
MANIFEST = "manifest.json"
PREFIX = "cache/"
#: Cache trees never exported: fetched article text is not ours to redistribute.
EXCLUDED_TREES = frozenset({"intel"})
MAX_MANIFEST_BYTES = 256 * 1024 * 1024
MAX_FILE_BYTES = 4 * 1024 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024 * 1024
MAX_FILES = 2_000_000
MAX_DEPTH = 6
_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+-]{0,199}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_CHUNK = 1024 * 1024


@dataclass(frozen=True, slots=True)
class BundleFile:
    path: str  # relative to the cache directory, "/"-separated
    sha256: str
    size: int


@dataclass(slots=True)
class BundleManifest:
    created: str
    tool_version: str
    files: list[BundleFile]
    sources: dict[str, int] = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)

    def to_json(self) -> bytes:
        doc = {
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "created": self.created,
            "tool_version": self.tool_version,
            "sources": dict(sorted(self.sources.items())),
            "files": [{"path": f.path, "sha256": f.sha256, "size": f.size} for f in self.files],
        }
        return json.dumps(doc, indent=1).encode()

    @classmethod
    def parse(cls, raw: bytes) -> BundleManifest:
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise BundleError("bundle manifest is not valid JSON") from exc
        if not isinstance(doc, dict) or doc.get("format") != FORMAT:
            raise BundleError("not a startup-sbom intel bundle")
        if doc.get("version") != FORMAT_VERSION:
            raise BundleError(f"unsupported bundle version {doc.get('version')!r}")
        items = doc.get("files")
        if not isinstance(items, list) or len(items) > MAX_FILES:
            raise BundleError("bundle manifest has no usable file list")
        files: list[BundleFile] = []
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, dict):
                raise BundleError("bundle manifest entry is not an object")
            path, digest, size = item.get("path"), item.get("sha256"), item.get("size")
            if not isinstance(path, str) or not cache_relpath_ok(path) or path in seen:
                raise BundleError(f"bundle manifest lists an unsafe or duplicate path: {path!r}")
            if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
                raise BundleError(f"bundle manifest has a bad digest for {path}")
            if (
                not isinstance(size, int)
                or isinstance(size, bool)
                or not 0 <= size <= MAX_FILE_BYTES
            ):
                raise BundleError(f"bundle manifest has a bad size for {path}")
            seen.add(path)
            files.append(BundleFile(path, digest, size))
        manifest = cls(
            created=str(doc.get("created", "")),
            tool_version=str(doc.get("tool_version", "")),
            files=files,
            sources={
                str(k): v
                for k, v in (doc.get("sources") or {}).items()
                if isinstance(v, int) and not isinstance(v, bool)
            }
            if isinstance(doc.get("sources"), dict)
            else {},
        )
        if manifest.total_bytes > MAX_TOTAL_BYTES:
            raise BundleError("bundle is larger than the import limit")
        return manifest


def cache_relpath_ok(path: str) -> bool:
    """Whether ``path`` is a plain relative cache path a bundle may carry."""
    parts = path.split("/")
    return (
        0 < len(parts) <= MAX_DEPTH
        and all(_SEGMENT.fullmatch(p) and p not in (".", "..") for p in parts)
        and parts[0] not in EXCLUDED_TREES
        and not parts[-1].startswith(".tmp-")
    )


class _HashingReader:
    """File reader that hashes what it hands out (so the tar holds what was hashed)."""

    def __init__(self, f: IO[bytes]) -> None:
        self._f = f
        self.digest = hashlib.sha256()
        self.size = 0

    def read(self, n: int = -1) -> bytes:
        data = self._f.read(n)
        self.digest.update(data)
        self.size += len(data)
        return data


class OfflineBundle:
    """Export and import the cache under ``cache_dir`` as one verifiable archive."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir

    # ------------------------------------------------------------------ export
    def files(self) -> list[str]:
        """Relative paths an export would carry, sorted."""
        if not self.cache_dir.is_dir():
            return []
        out: list[str] = []
        for path in self.cache_dir.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(self.cache_dir).as_posix()
            if cache_relpath_ok(rel):
                out.append(rel)
        return sorted(out)

    def manifest(self) -> BundleManifest:
        files: list[BundleFile] = []
        sources: Counter[str] = Counter()
        for rel in self.files():
            path = self.cache_dir / rel
            with path.open("rb") as f:
                digest = hashlib.file_digest(f, "sha256").hexdigest()
            files.append(BundleFile(rel, digest, path.stat().st_size))
            if rel.endswith(".meta.json"):
                sources[_meta_source(path)] += 1
        created = datetime.now(UTC).isoformat(timespec="seconds")
        return BundleManifest(created, __version__, files, dict(sources))

    def export(self, dest: Path, *, level: int = 3) -> BundleManifest:
        """Write the bundle to ``dest`` atomically and return its manifest."""
        manifest = self.manifest()
        if not manifest.files:
            raise BundleError(f"nothing to export: the cache at {self.cache_dir} is empty")
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tmp-", suffix=".tar.zst")
        partial = Path(tmp)
        try:
            with (
                os.fdopen(fd, "wb") as raw,
                zstd_module().ZstdFile(raw, mode="wb", level=level) as zf,
                tarfile.open(fileobj=zf, mode="w|", format=tarfile.PAX_FORMAT) as tar,
            ):
                body = manifest.to_json()
                tar.addfile(_member(MANIFEST, len(body)), io.BytesIO(body))
                for entry in manifest.files:
                    with (self.cache_dir / entry.path).open("rb") as f:
                        reader = _HashingReader(f)
                        tar.addfile(_member(PREFIX + entry.path, entry.size), reader)
                    if reader.digest.hexdigest() != entry.sha256:
                        raise BundleError(f"{entry.path} changed during export; run it again")
            partial.replace(dest)
        finally:
            partial.unlink(missing_ok=True)
        return manifest

    # ------------------------------------------------------------------ import
    def import_bundle(self, src: Path, *, expect_sha256: str | None = None) -> BundleManifest:
        """Verify ``src`` completely, then move its files into the cache."""
        if expect_sha256 is not None:
            want = expect_sha256.lower().removeprefix("sha256:")
            with src.open("rb") as f:
                got = hashlib.file_digest(f, "sha256").hexdigest()
            if got != want:
                raise BundleError(f"bundle digest is sha256:{got}, expected sha256:{want}")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(dir=self.cache_dir, prefix=".import-"))
        try:
            manifest = self._stage(src, staging)
            for entry in manifest.files:
                final = self.cache_dir / entry.path
                final.parent.mkdir(parents=True, exist_ok=True)
                (staging / entry.path).replace(final)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return manifest

    def _stage(self, src: Path, staging: Path) -> BundleManifest:
        try:
            with (
                src.open("rb") as raw,
                open_decompressor(raw, ZSTD) as stream,
                tarfile.open(fileobj=stream, mode="r|") as tar,
            ):
                return self._stage_members(tar, staging)
        except BundleError:
            raise
        except (OSError, EOFError, tarfile.TarError, zstd_module().ZstdError) as exc:
            raise BundleError(f"cannot read bundle {src.name}: {exc}") from exc

    @staticmethod
    def _stage_members(tar: tarfile.TarFile, staging: Path) -> BundleManifest:
        first = tar.next()
        if first is None or first.name != MANIFEST or not first.isreg():
            raise BundleError("bundle does not start with its manifest")
        if first.size > MAX_MANIFEST_BYTES:
            raise BundleError("bundle manifest is too large")
        manifest = BundleManifest.parse(_read_all(tar, first))
        expected = {f.path: f for f in manifest.files}
        seen: set[str] = set()
        while (member := tar.next()) is not None:  # streaming: iterating would replay
            rel = member.name.removeprefix(PREFIX)
            entry = expected.get(rel)
            if not member.name.startswith(PREFIX) or entry is None or rel in seen:
                raise BundleError(f"bundle carries an unexpected entry: {member.name!r}")
            if not member.isreg():
                raise BundleError(f"bundle entry {rel} is not a regular file")
            if member.size != entry.size:
                raise BundleError(f"bundle entry {rel} has the wrong size")
            target = staging / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            source = tar.extractfile(member)
            if source is None:  # pragma: no cover - isreg() above
                raise BundleError(f"bundle entry {rel} is unreadable")
            with target.open("xb") as out:
                while chunk := source.read(_CHUNK):
                    digest.update(chunk)
                    out.write(chunk)
            if digest.hexdigest() != entry.sha256:
                raise BundleError(f"bundle entry {rel} fails its SHA-256 check")
            seen.add(rel)
        missing = sorted(set(expected) - seen)
        if missing:
            raise BundleError(f"bundle is truncated: {len(missing)} file(s) missing")
        return manifest


def _member(name: str, size: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o644
    info.mtime = 0
    info.uname = info.gname = ""
    return info


def _read_all(tar: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    source = tar.extractfile(member)
    if source is None:  # pragma: no cover - checked isreg()
        raise BundleError("bundle manifest is unreadable")
    return source.read()


def _meta_source(path: Path) -> str:
    try:
        meta: Any = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return "unknown"
    source = meta.get("source") if isinstance(meta, dict) else None
    return source if isinstance(source, str) and source else "unknown"
