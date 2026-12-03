"""Runtime and peak-memory measurement for host processes and containers."""

from __future__ import annotations

import os
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict


class Measurement(BaseModel):
    """How long one tool run took and how much memory it used at its peak."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    runtime_s: float
    peak_rss_mb: float | None = None  # None: the process ended before it could be sampled
    exit_code: int
    method: str  # how the numbers were taken (see Docs/design/benchmark.md)


SAMPLED = "VmHWM of the scanner process, polled every 50 ms"


class PeakRssSampler(threading.Thread):
    """Polls ``VmHWM`` (the kernel's RSS high-water mark) of a running process.

    ``VmHWM`` only grows while one program runs, so the last value read before the
    process exits is its peak, give or take the final polling interval.  ``exec``
    starts a fresh mark, which is why the last reading is kept rather than the
    largest: a forked child briefly reports its parent's mark before it execs.
    """

    def __init__(self, pid: int, interval: float = 0.05) -> None:
        super().__init__(daemon=True)
        self.status = Path(f"/proc/{pid}/status")
        self.interval = interval
        self.peak_kb: int | None = None
        self._halt = threading.Event()

    @staticmethod
    def parse_hwm(status_text: str) -> int | None:
        """``VmHWM`` in kB from a ``/proc/<pid>/status`` text, if present."""
        for line in status_text.splitlines():
            if line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1])
        return None

    def run(self) -> None:
        while not self._halt.is_set():
            try:
                value = self.parse_hwm(self.status.read_text(encoding="utf-8"))
            except OSError:
                return  # the process is gone
            if value is not None:  # a zombie has no VmHWM line: keep the last reading
                self.peak_kb = value
            self._halt.wait(self.interval)

    def finish(self) -> float | None:
        """Stop sampling and return the peak in MiB."""
        self._halt.set()
        self.join(timeout=5)
        return round(self.peak_kb / 1024, 1) if self.peak_kb else None


class HostProcess:
    """Runs a command on the host, measured the same way as a container's process.

    ``wait4``'s ``ru_maxrss`` is not used: it survives ``exec``, so a child forked from
    this (large) harness would report the harness's own memory."""

    def __init__(self, argv: Sequence[str], env: Mapping[str, str] | None = None) -> None:
        self.argv = list(argv)
        self.env = {**os.environ, **(env or {})}

    def run(self, log_path: Path) -> Measurement:
        """Run to completion, sending stdout and stderr to ``log_path``."""
        with log_path.open("wb") as log:
            start = time.monotonic()
            proc = subprocess.Popen(  # noqa: S603 - fixed argv built by the harness
                self.argv, stdout=log, stderr=subprocess.STDOUT, env=self.env
            )
            sampler = PeakRssSampler(proc.pid)
            sampler.start()
            exit_code = proc.wait()
            runtime = time.monotonic() - start
        return Measurement(
            runtime_s=round(runtime, 2),
            peak_rss_mb=sampler.finish(),
            exit_code=exit_code,
            method=SAMPLED,
        )
