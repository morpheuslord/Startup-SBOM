"""The few Docker operations the benchmark needs, through the ``docker`` CLI."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from bench.measure import SAMPLED, Measurement, PeakRssSampler

_FRACTION = re.compile(r"\.(\d{6})\d*")


class DockerError(RuntimeError):
    """A docker command failed."""


@dataclass(frozen=True, slots=True)
class Mount:
    """A bind mount, or with ``image=True`` a read-only mount of an image's rootfs."""

    source: str
    target: str
    read_only: bool = False
    image: bool = False

    def arg(self) -> str:
        kind = "image" if self.image else "bind"
        value = f"type={kind},source={self.source},target={self.target}"
        return value + (",readonly" if self.read_only or self.image else "")


@dataclass(slots=True)
class ContainerSpec:
    """One throwaway container: no network unless asked for, removed afterwards."""

    image: str
    args: list[str] = field(default_factory=list)
    mounts: list[Mount] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    entrypoint: str | None = None
    network: str = "none"
    user: str | None = None

    def options(self, platform: str) -> list[str]:
        opts = ["--platform", platform, "--network", self.network]
        for mount in self.mounts:
            opts += ["--mount", mount.arg()]
        for key, value in sorted(self.env.items()):
            opts += ["--env", f"{key}={value}"]
        if self.entrypoint is not None:
            opts += ["--entrypoint", self.entrypoint]
        if self.user is not None:
            opts += ["--user", self.user]
        return opts


class Docker:
    """Wraps the ``docker`` CLI for pulling, saving and running pinned images."""

    def __init__(self, platform: str = "linux/amd64", binary: str = "docker") -> None:
        self.platform = platform
        self.binary = binary

    def _cmd(self, *args: str, timeout: float | None = None) -> str:
        try:
            done = subprocess.run(  # noqa: S603 - fixed docker argv built by the harness
                [self.binary, *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise DockerError(f"docker {args[0]}: {exc}") from exc
        if done.returncode != 0:
            raise DockerError(f"docker {' '.join(args[:2])}: {done.stderr.strip()[-2000:]}")
        return done.stdout

    # -- images ---------------------------------------------------------------
    def resolve_digest(self, ref: str) -> str:
        """Current registry digest (the multi-arch index when there is one) of ``ref``."""
        out = self._cmd(
            "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest.Digest}}"
        )
        digest = json.loads(out)
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise DockerError(f"no digest for {ref}: {out.strip()}")
        return digest

    def pull(self, ref: str) -> None:
        self._cmd("pull", "--quiet", "--platform", self.platform, ref)

    def save(self, ref: str, dest: Path) -> None:
        self._cmd("save", "--platform", self.platform, "--output", str(dest), ref)

    def image_id(self, ref: str) -> str:
        return self._cmd("image", "inspect", "--format", "{{.Id}}", ref).strip()

    def version(self) -> str:
        return self._cmd("version", "--format", "{{.Server.Version}}").strip()

    # -- containers -----------------------------------------------------------
    def run(self, spec: ContainerSpec, timeout: float = 600) -> str:
        """Run to completion and return stdout; a non-zero exit raises."""
        return self._cmd(
            "run", "--rm", *spec.options(self.platform), spec.image, *spec.args, timeout=timeout
        )

    def run_measured(self, spec: ContainerSpec, log_path: Path) -> Measurement:
        """Run while sampling the container's main process; logs go to ``log_path``."""
        cid = self._cmd("create", *spec.options(self.platform), spec.image, *spec.args).strip()
        try:
            self._cmd("start", cid)
            pid = int(self._cmd("inspect", "--format", "{{.State.Pid}}", cid).strip() or 0)
            sampler = PeakRssSampler(pid) if pid > 0 else None
            if sampler is not None:
                sampler.start()
            exit_code = int(self._cmd("wait", cid).strip())
            peak = sampler.finish() if sampler is not None else None
            times = self._cmd(
                "inspect", "--format", "{{.State.StartedAt}} {{.State.FinishedAt}}", cid
            ).split()
            log_path.write_text(self._logs(cid), encoding="utf-8")
        finally:
            self._cmd("rm", "--force", cid)
        return Measurement(
            runtime_s=round(self.elapsed(times[0], times[1]), 2),
            peak_rss_mb=peak,
            exit_code=exit_code,
            method=f"container StartedAt..FinishedAt; {SAMPLED}",
        )

    def _logs(self, cid: str) -> str:
        done = subprocess.run(  # noqa: S603 - fixed docker argv built by the harness
            [self.binary, "logs", cid], capture_output=True, text=True, check=False
        )
        return done.stdout + done.stderr

    @staticmethod
    def elapsed(started: str, finished: str) -> float:
        """Seconds between two Docker RFC 3339 timestamps (nanosecond precision)."""

        def parse(stamp: str) -> datetime:
            return datetime.fromisoformat(_FRACTION.sub(r".\1", stamp).replace("Z", "+00:00"))

        return (parse(finished) - parse(started)).total_seconds()
