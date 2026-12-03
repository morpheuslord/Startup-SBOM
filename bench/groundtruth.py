"""Package-DB ground truth, read with the distro's own tools in a throwaway container.

This runs the target image (``--network none``, removed afterwards).  That is fine for
the benchmark harness; Startup-SBOM itself never executes target content.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar

from bench.config import ImageSpec, PackageDb, Pins
from bench.docker import ContainerSpec, Docker, Mount
from bench.metrics import PackageRef, PackageSet


class GroundTruthProbe(ABC):
    """Lists an image's installed packages from its package database."""

    kind: ClassVar[PackageDb]

    def collect(self, docker: Docker, image: ImageSpec, pins: Pins) -> PackageSet:
        return self.parse(docker.run(self.container(image, pins)))

    @abstractmethod
    def container(self, image: ImageSpec, pins: Pins) -> ContainerSpec:
        """The throwaway container that prints the package list."""

    @abstractmethod
    def parse(self, output: str) -> PackageSet:
        """Turn the tool's output into packages."""

    @staticmethod
    def _tab_rows(output: str, columns: int) -> list[list[str]]:
        rows = []
        for line in output.splitlines():
            cells = line.split("\t")
            if len(cells) >= columns and cells[0].strip():
                rows.append(cells)
        return rows


class DpkgProbe(GroundTruthProbe):
    """``dpkg-query`` inside the image; only packages in the installed state count."""

    kind = PackageDb.DPKG
    FORMAT = "${Package}\\t${Version}\\t${db:Status-Abbrev}\\n"

    def container(self, image: ImageSpec, pins: Pins) -> ContainerSpec:
        return ContainerSpec(
            image=image.pinned, entrypoint="dpkg-query", args=["-W", "-f", self.FORMAT]
        )

    def parse(self, output: str) -> PackageSet:
        # db:Status-Abbrev is e.g. "ii " / "rc ": the second letter is the current state.
        return PackageSet(
            PackageRef.of(name, version)
            for name, version, state, *_ in self._tab_rows(output, 3)
            if len(state) >= 2 and state[1] == "i"
        )


class DistrolessDpkgProbe(DpkgProbe):
    """Distroless images keep one control stanza per package in ``status.d`` and ship
    no dpkg.  A helper Debian image mounts the target read-only, joins the stanzas into
    a status file (they carry no ``Status:`` line because every entry is installed) and
    reads it with the helper's ``dpkg-query --admindir``."""

    kind = PackageDb.DPKG_STATUS_D
    SCRIPT = (
        'set -eu; db=$(mktemp -d); mkdir -p "$db/info" "$db/updates"; '
        "for f in /target/var/lib/dpkg/status.d/*; do "
        'case "$f" in *.md5sums) ;; *) '
        "sed '/^Package:/a Status: install ok installed' \"$f\"; echo ;; esac; "
        'done > "$db/status"; '
        'exec dpkg-query --admindir="$db" -W -f "$1"'
    )

    def container(self, image: ImageSpec, pins: Pins) -> ContainerSpec:
        if image.helper is None:
            raise ValueError(f"{image.name}: no helper image for status.d")
        return ContainerSpec(
            image=pins.image(image.helper).pinned,
            entrypoint="sh",
            args=["-c", self.SCRIPT, "probe", self.FORMAT],
            mounts=[Mount(source=image.pinned, target="/target", image=True)],
        )


class RpmProbe(GroundTruthProbe):
    """``rpm -qa`` inside the image.  ``gpg-pubkey`` entries are imported signing keys
    stored as headers, not software, so they are left out."""

    kind = PackageDb.RPM
    FORMAT = "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{ARCH}\\n"

    def container(self, image: ImageSpec, pins: Pins) -> ContainerSpec:
        return ContainerSpec(
            image=image.pinned, entrypoint="rpm", args=["-qa", "--qf", self.FORMAT]
        )

    def parse(self, output: str) -> PackageSet:
        return PackageSet(
            PackageRef.of(name, version)
            for name, version, *_ in self._tab_rows(output, 3)
            if name != "gpg-pubkey"
        )


class ApkProbe(GroundTruthProbe):
    """``apk info -v`` inside the image: one ``name-version-rN`` per line."""

    kind = PackageDb.APK

    def container(self, image: ImageSpec, pins: Pins) -> ContainerSpec:
        return ContainerSpec(image=image.pinned, entrypoint="apk", args=["info", "-v"])

    def parse(self, output: str) -> PackageSet:
        refs = []
        for line in output.splitlines():
            parts = line.strip().rsplit("-", 2)
            # apk versions always end in "-r<N>", so the last two dash fields are the version
            if len(parts) == 3 and parts[0] and parts[2].startswith("r"):
                refs.append(PackageRef.of(parts[0], f"{parts[1]}-{parts[2]}"))
        return PackageSet(refs)


PROBES: dict[PackageDb, GroundTruthProbe] = {
    p.kind: p for p in (DpkgProbe(), DistrolessDpkgProbe(), RpmProbe(), ApkProbe())
}
