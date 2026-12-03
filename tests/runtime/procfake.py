"""A fake ``/proc`` tree for runtime-evidence tests (the real one is never read)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

HOST_NS = "mnt:[4026531841]"
#: The pid the fake ``/proc/self`` points at (the scanner itself).
SELF_PID = "999"


@dataclass
class Proc:
    """One fake process: what its ``comm``, ``maps``, ``cgroup`` and ``ns/mnt`` say."""

    maps: str = ""
    comm: str = "proc"
    cgroup: str = "0::/\n"
    mnt_ns: str | None = HOST_NS
    maps_mode: int | None = None  # e.g. 0o000 to make maps unreadable
    has_maps: bool = True  # False: the process exited between listdir and open


def line(
    path: str,
    inode: int,
    *,
    perms: str = "r-xp",
    dev: str = "fd:01",
    deleted: bool = False,
    start: int = 0x7F0000000000,
) -> str:
    """One ``/proc/<pid>/maps`` line, padded the way the kernel pads it."""
    tail = f"{path} (deleted)" if deleted else path
    return f"{start:x}-{start + 0x1000:x} {perms} 00000000 {dev} {inode:<10d}{' ' * 16}{tail}\n"


def build_proc(root: Path, procs: dict[str, Proc], *, self_ns: str = HOST_NS) -> Path:
    """Materialise ``procs`` under ``root`` plus a ``self`` link to :data:`SELF_PID`."""
    root.mkdir(parents=True, exist_ok=True)
    everything = {SELF_PID: Proc(maps=line("/usr/bin/python3", 1), mnt_ns=self_ns), **procs}
    for pid, proc in everything.items():
        d = root / pid
        (d / "ns").mkdir(parents=True, exist_ok=True)
        (d / "comm").write_text(proc.comm + "\n")
        (d / "cgroup").write_text(proc.cgroup)
        if proc.mnt_ns is not None:
            os.symlink(proc.mnt_ns, d / "ns" / "mnt")
        if proc.has_maps:
            (d / "maps").write_text(proc.maps)
            if proc.maps_mode is not None:
                os.chmod(d / "maps", proc.maps_mode)
    os.symlink(SELF_PID, root / "self")
    # Entries a real /proc also has: never treated as processes.
    (root / "net").mkdir()
    (root / "sys").mkdir()
    (root / "1a").mkdir()
    (root / "cpuinfo").write_text("processor : 0\n")
    return root
