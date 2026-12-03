"""Format registry, rendering entry points and atomic report writing.

Text formats render to ``str``; binary formats (PDF) set
:attr:`FormatSpec.render_bytes` and are only available through
:func:`render_bytes`, which also encodes every text format as UTF-8.
Directory formats (``fixes``) set :attr:`FormatSpec.render_files` and are only
written by :func:`write_reports`, into a directory named by ``default_filename``.
"""

from __future__ import annotations

import contextlib
import os
import pathlib
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from startup_sbom.errors import OutputError
from startup_sbom.models import Report
from startup_sbom.report.cdxvex import render_cdx_vex
from startup_sbom.report.csaf import render_csaf_vex
from startup_sbom.report.cyclonedx import render_cyclonedx
from startup_sbom.report.defectdojo import render_defectdojo
from startup_sbom.report.fixes import render_fixes
from startup_sbom.report.graphs import render_dot, render_mermaid
from startup_sbom.report.html import render_html
from startup_sbom.report.markdown import render_markdown
from startup_sbom.report.native import RenderOptions, render_native
from startup_sbom.report.ocsf import render_ocsf
from startup_sbom.report.openvex import render_openvex
from startup_sbom.report.sarif import render_sarif
from startup_sbom.report.spdx import render_spdx
from startup_sbom.report.spdx3 import render_spdx3

# Reports describe a system's vulnerabilities, so they are written owner-only;
# loosen the mode after writing if a report is meant to be shared.
FILE_MODE = 0o600


TextRenderer = Callable[[Report, RenderOptions], str]
BytesRenderer = Callable[[Report, RenderOptions], bytes]
FilesRenderer = Callable[[Report, RenderOptions], dict[str, bytes]]


@dataclass(frozen=True, slots=True)
class FormatSpec:
    """An output format: its name, default file name and renderer(s).

    ``render_bytes`` is set for binary formats; their ``render`` raises
    :class:`~startup_sbom.errors.OutputError` because the text API cannot carry them.
    ``render_files`` is set for directory formats (relative path -> bytes).
    """

    name: str
    default_filename: str
    render: TextRenderer
    description: str = ""
    render_bytes: BytesRenderer | None = None
    render_files: FilesRenderer | None = None

    @property
    def binary(self) -> bool:
        """Whether this format produces bytes rather than text."""
        return self.render_bytes is not None

    @property
    def directory(self) -> bool:
        """Whether this format writes a directory of files."""
        return self.render_files is not None


def _text_unavailable(
    fmt: str, why: str = "is a binary format; use render_bytes() or"
) -> TextRenderer:
    def render_text(report: Report, options: RenderOptions) -> str:
        raise OutputError(f"{fmt!r} {why} write_reports()")

    return render_text


def _render_pdf(report: Report, options: RenderOptions) -> bytes:
    from startup_sbom.report.pdf import render_pdf  # lazy: the engine is an optional extra

    return render_pdf(report, options)


FORMATS: dict[str, FormatSpec] = {
    spec.name: spec
    for spec in (
        FormatSpec("json", "report.json", render_native, "native report (all analysis)"),
        FormatSpec("cyclonedx", "sbom.cdx.json", render_cyclonedx, "CycloneDX SBOM"),
        FormatSpec("spdx", "sbom.spdx.json", render_spdx, "SPDX 2.3 SBOM"),
        FormatSpec("spdx3", "sbom.spdx3.json", render_spdx3, "SPDX 3.0.1 SBOM (JSON-LD)"),
        FormatSpec("sarif", "results.sarif", render_sarif, "SARIF 2.1.0 (code scanning)"),
        FormatSpec("openvex", "vex.openvex.json", render_openvex, "OpenVEX 0.2.0"),
        FormatSpec("cdx-vex", "vex.cdx.json", render_cdx_vex, "CycloneDX VEX"),
        FormatSpec("csaf-vex", "vex.csaf.json", render_csaf_vex, "CSAF 2.0 VEX"),
        FormatSpec("markdown", "report.md", render_markdown, "Markdown report (Mermaid)"),
        FormatSpec("html", "report.html", render_html, "self-contained HTML report"),
        FormatSpec("dot", "attack-graph.dot", render_dot, "Graphviz attack graph"),
        FormatSpec("mermaid", "attack-graph.mmd", render_mermaid, "Mermaid attack graph"),
        FormatSpec(
            "defectdojo",
            "findings.defectdojo.json",
            render_defectdojo,
            "DefectDojo Generic Findings Import",
        ),
        FormatSpec("ocsf", "findings.ocsf.jsonl", render_ocsf, "OCSF 1.10.0 Vulnerability Finding"),
        FormatSpec(
            "pdf",
            "report.pdf",
            _text_unavailable("pdf"),
            "PDF report (optional extra: startup-sbom[pdf])",
            render_bytes=_render_pdf,
        ),
        FormatSpec(
            "fixes",
            "fixes",
            _text_unavailable("fixes", "writes a directory; use"),
            "fix artifacts: systemd drop-ins, Ansible, Dockerfile lines (never applied)",
            render_files=render_fixes,
        ),
    )
}


def _spec(fmt: str) -> FormatSpec:
    spec = FORMATS.get(fmt)
    if spec is None:
        raise OutputError(f"unknown output format {fmt!r} (choose from {', '.join(FORMATS)})")
    return spec


def render(report: Report, fmt: str, options: RenderOptions | None = None) -> str:
    """Render ``report`` in text format ``fmt`` (a key of :data:`FORMATS`).

    Binary formats raise :class:`OutputError`; use :func:`render_bytes` for them.
    """
    spec = _spec(fmt)
    if spec.binary:
        raise OutputError(f"{fmt!r} is a binary format; use render_bytes() or write_reports()")
    if spec.directory:
        raise OutputError(f"{fmt!r} writes a directory; use write_reports()")
    return spec.render(report, options or RenderOptions())


def render_bytes(report: Report, fmt: str, options: RenderOptions | None = None) -> bytes:
    """Render ``report`` in any format as bytes (text formats are UTF-8 encoded)."""
    spec = _spec(fmt)
    opts = options or RenderOptions()
    if spec.directory:
        raise OutputError(f"{fmt!r} writes a directory; use write_reports()")
    if spec.render_bytes is not None:
        return spec.render_bytes(report, opts)
    return spec.render(report, opts).encode("utf-8")


def atomic_write(path: pathlib.Path, data: str | bytes) -> pathlib.Path:
    """Atomically replace ``path`` with ``data`` (``str`` is UTF-8 encoded; mode 0644).

    The parent directory is created.  A symlink (or non-regular file) at the
    destination is refused; the temporary file lives in the same directory so the
    final :func:`os.replace` is atomic and never follows a destination symlink.
    """
    path = pathlib.Path(path)
    parent = path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise OutputError(f"cannot create output directory {parent}: {exc}") from exc
    if path.is_symlink():
        raise OutputError(f"refusing to write through a symlink: {path}")
    if path.exists() and not path.is_file():
        raise OutputError(f"output path exists and is not a regular file: {path}")
    try:
        fd, tmp = tempfile.mkstemp(dir=parent, prefix=f".{path.name}.", suffix=".tmp")
    except OSError as exc:
        raise OutputError(f"cannot write {path}: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data.encode("utf-8") if isinstance(data, str) else data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, FILE_MODE)
        if path.is_symlink():  # re-check: replacing a symlink would not follow it, but refuse
            raise OutputError(f"refusing to write through a symlink: {path}")
        os.replace(tmp, path)
    except OutputError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise OutputError(f"cannot write {path}: {exc}") from exc
    return path


def write_reports(
    report: Report,
    outputs: Mapping[str, pathlib.Path],
    options: RenderOptions | None = None,
) -> list[pathlib.Path]:
    """Render every ``format → path`` in ``outputs`` and write each atomically.

    All formats are rendered before anything is written, so a rendering error
    leaves no partial set of files.  Returns the written paths in input order; a
    directory format's path is its directory, and each of its files is written
    atomically inside it.
    """
    opts = options or RenderOptions()
    seen: dict[str, str] = {}
    for fmt, dest in outputs.items():
        if fmt not in FORMATS:
            raise OutputError(f"unknown output format {fmt!r} (choose from {', '.join(FORMATS)})")
        key = os.path.normcase(os.path.abspath(dest))
        if key in seen:
            raise OutputError(f"formats {seen[key]!r} and {fmt!r} both write to {dest}")
        seen[key] = fmt
    rendered: list[tuple[pathlib.Path, bytes | dict[str, bytes]]] = []
    for fmt, dest in outputs.items():
        files = FORMATS[fmt].render_files
        data = files(report, opts) if files is not None else render_bytes(report, fmt, opts)
        rendered.append((pathlib.Path(dest), data))
    written: list[pathlib.Path] = []
    for dest, data in rendered:
        if isinstance(data, dict):
            written.append(_write_tree(dest, data))
        else:
            written.append(atomic_write(dest, data))
    return written


def _write_tree(root: pathlib.Path, files: Mapping[str, bytes]) -> pathlib.Path:
    """Write ``files`` (relative POSIX paths) under ``root``, each atomically."""
    if root.is_symlink() or (root.exists() and not root.is_dir()):
        raise OutputError(f"output path exists and is not a directory: {root}")
    for rel, data in files.items():
        parts = rel.split("/")
        if rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
            raise OutputError(f"refusing to write outside {root}: {rel!r}")
        atomic_write(root.joinpath(*parts), data)
    return root
