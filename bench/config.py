"""The pinned benchmark inputs (``bench/pins.json``): images and scanner images."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from bench.docker import Docker

PINS_PATH = Path(__file__).with_name("pins.json")


class PackageDb(StrEnum):
    """Which package database holds an image's ground truth, and how to read it."""

    DPKG = "dpkg"  # dpkg-query inside the image
    DPKG_STATUS_D = "dpkg-status-d"  # distroless: /var/lib/dpkg/status.d, read by a helper
    RPM = "rpm"  # rpm -qa inside the image
    APK = "apk"  # apk info inside the image


class _Pinned(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ref: str  # human tag, e.g. "debian:12"
    digest: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")

    @property
    def pinned(self) -> str:
        """The reference Docker pulls: tag for readers, digest for reproducibility."""
        return f"{self.ref}@{self.digest}"


class ToolImage(_Pinned):
    """An official scanner image (Trivy, Grype), pinned by version tag and digest."""


class ImageSpec(_Pinned):
    """One benchmark target image."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]*$")
    pkgdb: PackageDb
    helper: str | None = None  # image name whose tools read this image's package DB


class Pins(BaseModel):
    """Everything a run needs pinned, plus the day the digests were resolved."""

    model_config = ConfigDict(extra="forbid")

    platform: str = "linux/amd64"
    resolved: str
    trivy: ToolImage
    grype: ToolImage
    images: list[ImageSpec]

    @model_validator(mode="after")
    def _check_names(self) -> Pins:
        names = [i.name for i in self.images]
        if len(set(names)) != len(names):
            raise ValueError("image names must be unique")
        for image in self.images:
            if image.pkgdb is PackageDb.DPKG_STATUS_D and image.helper not in names:
                raise ValueError(f"{image.name}: dpkg-status-d needs a helper image")
        return self

    @classmethod
    def load(cls, path: Path = PINS_PATH) -> Pins:
        return cls.model_validate_json(path.read_text(encoding="utf-8"))

    def save(self, path: Path = PINS_PATH) -> None:
        path.write_text(self.model_dump_json(indent=2) + "\n", encoding="utf-8")

    def image(self, name: str) -> ImageSpec:
        for image in self.images:
            if image.name == name:
                return image
        raise KeyError(name)

    def select(self, names: list[str] | None) -> list[ImageSpec]:
        """The named images in pin order, or all of them."""
        if not names:
            return list(self.images)
        return [self.image(n) for n in names]

    def refreshed(self, docker: Docker, *, tools: bool = False) -> Pins:
        """Re-resolve every image tag to today's digest (scanner tags only with ``tools``)."""
        images = [
            i.model_copy(update={"digest": docker.resolve_digest(i.ref)}) for i in self.images
        ]
        update: dict[str, object] = {
            "images": images,
            "resolved": datetime.now(UTC).date().isoformat(),
        }
        if tools:
            for key in ("trivy", "grype"):
                tool: ToolImage = getattr(self, key)
                update[key] = tool.model_copy(update={"digest": docker.resolve_digest(tool.ref)})
        return self.model_copy(update=update)
