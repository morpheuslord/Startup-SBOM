"""The running Linux host (``host:``) and its live runtime facts.

``host:`` analyses ``/`` read-only through :class:`DirectoryRootFS`.  The live
helpers only ever read the *host's* own ``/proc`` or run the *host's*
``systemd-analyze``; they are never used for any other target, and nothing
from an analysed image is ever executed.

:class:`ProcReader` reads ``/proc/<pid>/maps`` (which code each process has
mapped) and ``/proc/<pid>/cgroup`` (which systemd unit it belongs to).  Every
value in there is untrusted: process names are chosen by whoever started the
process, and file names can contain anything.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass, field

from startup_sbom.boottime import parse_blame
from startup_sbom.errors import TargetError
from startup_sbom.initsys.systemd.parser import parse_unit_name
from startup_sbom.models import ListenAddress
from startup_sbom.rootfs import DirectoryRootFS
from startup_sbom.textsafe import safe

log = logging.getLogger(__name__)

TCP_LISTEN = "0A"
UDP_UNCONNECTED = "07"
BLAME_TIMEOUT = 30.0
_MAX_PROC_NET = 64 * 1024 * 1024
_MAX_PROC_MAPS = 16 * 1024 * 1024
_MAX_PROC_SMALL = 64 * 1024
#: Upper bound on processes read in one scan (a busy host has a few thousand).
MAX_PROCESSES = 16_384
DELETED = " (deleted)"


def is_linux() -> bool:
    """True on a Linux host."""
    return sys.platform.startswith("linux")


def open_host(root: str = "/") -> DirectoryRootFS:
    """Open the live host root read-only (Linux only)."""
    if not is_linux():
        raise TargetError(
            "host: scans the running Linux host and is only supported on Linux; on "
            f"{sys.platform} scan an image (docker:<image>, docker-archive:<file>) or a "
            "directory (dir:<path>) instead"
        )
    return DirectoryRootFS(root)


def is_systemd_booted(root: str = "/") -> bool:
    """True if the host was booted with systemd (``/run/systemd/system`` exists)."""
    return is_linux() and os.path.isdir(os.path.join(root, "run", "systemd", "system"))


def _decode_addr(hexaddr: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    # Each 32-bit word is printed with %08X in host byte order: re-pack natively.
    words = [int(hexaddr[i : i + 8], 16) for i in range(0, len(hexaddr), 8)]
    raw = b"".join(struct.pack("=I", w) for w in words)
    if len(raw) == 4:
        return ipaddress.IPv4Address(raw)
    addr = ipaddress.IPv6Address(raw)
    return addr.ipv4_mapped or addr


def parse_proc_net(text: str, protocol: str, source: str) -> list[ListenAddress]:
    """Parse one ``/proc/net/{tcp,tcp6,udp,udp6}`` table into listening sockets."""
    want = TCP_LISTEN if protocol == "tcp" else UDP_UNCONNECTED
    out: list[ListenAddress] = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 4 or cols[3].upper() != want:
            continue
        addr_hex, _, port_hex = cols[1].partition(":")
        try:
            addr = _decode_addr(addr_hex)
            port = int(port_hex, 16)
        except (ValueError, struct.error):
            continue
        out.append(
            ListenAddress(
                protocol=protocol,
                address=str(addr),
                port=port,
                scope="loopback" if addr.is_loopback else "network",
                source=source,
            )
        )
    return out


def live_listeners(proc_root: str = "/proc") -> list[ListenAddress]:
    """Listening TCP and bound UDP sockets of the host network namespace (Linux only)."""
    if not is_linux():
        return []
    found: dict[tuple[str, str | None, int | None], ListenAddress] = {}
    for fname, protocol in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        path = os.path.join(proc_root, "net", fname)
        try:
            with open(path, "rb") as f:
                text = f.read(_MAX_PROC_NET).decode("ascii", "replace")
        except OSError:
            continue
        for la in parse_proc_net(text, protocol, f"/proc/net/{fname}"):
            found.setdefault((la.protocol, la.address, la.port), la)
    return sorted(found.values(), key=lambda la: (la.protocol, la.port or 0, la.address or ""))


def live_boot_timing() -> dict[str, float]:
    """Unit start-up times from the running host's ``systemd-analyze blame`` (ms)."""
    if not is_systemd_booted():
        return {}
    exe = shutil.which("systemd-analyze")
    if not exe:
        log.info("systemd-analyze not found; boot timing unavailable")
        return {}
    try:
        proc = subprocess.run(  # noqa: S603 - host tool, fixed argv, no shell
            [exe, "blame", "--no-pager"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=BLAME_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("systemd-analyze blame failed: %s", exc)
        return {}
    if proc.returncode != 0:
        log.warning("systemd-analyze blame exited with %d", proc.returncode)
        return {}
    return parse_blame(proc.stdout[: 8 * 1024 * 1024].decode("utf-8", "replace"))


# --------------------------------------------------------------------------- live processes
@dataclass(frozen=True, slots=True)
class MappedFile:
    """One file a process has mapped as executable code."""

    path: str
    inode: int
    deleted: bool = False  # the kernel marks a mapping "(deleted)" once its file is gone


@dataclass(slots=True)
class LiveProcess:
    """A running process: its name, its systemd unit and the code files it maps."""

    pid: int
    name: str
    unit: str | None
    mapped: list[MappedFile] = field(default_factory=list)


@dataclass(slots=True)
class ProcSnapshot:
    """What one pass over ``/proc`` could see, plus what it could not."""

    processes: list[LiveProcess] = field(default_factory=list)
    unreadable: int = 0  # maps refused (other users' processes without root)
    other_namespace: int = 0  # in another mount namespace: their paths are not ours
    truncated: bool = False  # stopped at MAX_PROCESSES


class ProcReader:
    """Reads the live host's ``/proc`` (never a target's): memory maps and cgroups.

    ``proc_root`` exists so tests can point the reader at a fake tree.
    """

    def __init__(self, proc_root: str = "/proc", *, max_processes: int = MAX_PROCESSES) -> None:
        self.proc_root = proc_root
        self.max_processes = max_processes

    def snapshot(self) -> ProcSnapshot:
        """Every readable process with at least one file-backed code mapping."""
        snap = ProcSnapshot()
        if not is_linux():
            return snap
        try:
            names = os.listdir(self.proc_root)
        except OSError as exc:
            log.info("cannot list %s: %s", self.proc_root, exc)
            return snap
        pids = sorted(int(n) for n in names if n.isdigit() and len(n) < 12)
        if len(pids) > self.max_processes:
            pids, snap.truncated = pids[: self.max_processes], True
        own = self._link("self")
        own_ns = self._link("self", "ns", "mnt")
        for pid in pids:
            if str(pid) == own:
                continue  # the scanner itself
            ns = self._link(str(pid), "ns", "mnt")
            if own_ns is not None and ns is not None and ns != own_ns:
                snap.other_namespace += 1
                continue
            try:
                maps = self._read(str(pid), "maps", limit=_MAX_PROC_MAPS)
            except PermissionError:
                snap.unreadable += 1
                continue
            except OSError:
                continue  # the process exited while we looked
            mapped = self.parse_maps(maps)
            if not mapped:
                continue  # kernel threads map nothing
            name = self._try_read(str(pid), "comm").strip() or f"pid {pid}"
            unit = self.unit_of(self._try_read(str(pid), "cgroup"))
            snap.processes.append(LiveProcess(pid, safe(name, 64), unit, mapped))
        return snap

    @staticmethod
    def parse_maps(text: str) -> list[MappedFile]:
        """Executable, file-backed mappings of one ``maps`` file (one per path).

        A line is ``start-end perms offset dev inode [path]``; the path can hold
        spaces and ends in `` (deleted)`` when its file was removed or replaced.
        Lines that do not fit (heap, stack, vdso, garbage) are skipped.
        """
        found: dict[str, MappedFile] = {}
        for line in text.splitlines():
            parts = line.split(maxsplit=5)
            if len(parts) < 6 or "x" not in parts[1]:
                continue
            try:
                inode = int(parts[4])
            except ValueError:
                continue
            path = parts[5]
            deleted = path.endswith(DELETED)
            if deleted:
                path = path[: -len(DELETED)]
            if inode <= 0 or not path.startswith("/") or "\x00" in path:
                continue
            prev = found.get(path)
            if prev is None or (deleted and not prev.deleted):
                found[path] = MappedFile(path, inode, deleted)
        return list(found.values())

    @staticmethod
    def unit_of(text: str) -> str | None:
        """The systemd unit owning a process, from ``/proc/<pid>/cgroup``.

        The unified (v2, ``0::``) line is tried before the v1 ``name=systemd`` one.  The
        innermost ``.service`` in the path is the unit to restart (a user service
        under ``user@1000.service`` names itself); otherwise the innermost ``.scope``.
        """
        paths: dict[str, str] = {}
        for line in text.splitlines():
            hid, _, rest = line.partition(":")
            controllers, sep, path = rest.partition(":")
            if not sep:
                continue
            if hid == "0" and not controllers:
                paths.setdefault("v2", path)
            elif "name=systemd" in controllers.split(","):
                paths.setdefault("v1", path)
        for path in (paths.get("v2", ""), paths.get("v1", "")):
            units = [c for c in path.split("/") if c and parse_unit_name(c) is not None]
            for suffix in (".service", ".scope"):
                for comp in reversed(units):
                    if comp.endswith(suffix):
                        return comp
        return None

    def _read(self, *parts: str, limit: int = _MAX_PROC_SMALL) -> str:
        with open(os.path.join(self.proc_root, *parts), "rb") as f:
            return f.read(limit).decode("utf-8", "replace")

    def _try_read(self, *parts: str) -> str:
        try:
            return self._read(*parts)
        except OSError:
            return ""

    def _link(self, *parts: str) -> str | None:
        try:
            return os.readlink(os.path.join(self.proc_root, *parts))
        except OSError:
            return None
