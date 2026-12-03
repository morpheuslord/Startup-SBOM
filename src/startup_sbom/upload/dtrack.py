"""Upload a CycloneDX SBOM and VEX to Dependency-Track over its REST API.

* ``PUT /api/v1/bom`` with the base64 BOM, project name and version (optionally
  creating the project), answered with a processing token;
* ``GET /api/v1/event/token/{token}`` until Dependency-Track has processed it;
* ``PUT /api/v1/vex`` with the base64 CycloneDX VEX, once the BOM is in.

The server is the one the user named with ``--url``: a credentialed ``ScopedOrigin``
on this client only.  The API key from ``DTRACK_API_KEY`` travels in the ``X-Api-Key``
header to that origin and nowhere else.
"""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from startup_sbom.errors import NetworkError, OutputError
from startup_sbom.net import HttpClient, ScopedOrigin

API_KEY_ENV = "DTRACK_API_KEY"
MAX_DOCUMENT_BYTES = 128 * 1024 * 1024  # far above real SBOMs; refuses absurd inputs early
MAX_NAME = 255
_TOKEN = re.compile(r"^[0-9a-fA-F-]{8,64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")

# What a refusal from Dependency-Track usually means, by HTTP status.
_HINTS = {
    400: "Dependency-Track rejected the document; is it CycloneDX JSON?",
    401: f"Dependency-Track refused the API key; check {API_KEY_ENV}",
    403: (
        "the API key's team lacks a permission: BOM_UPLOAD (plus "
        "PROJECT_CREATION_UPLOAD to create projects, VULNERABILITY_ANALYSIS for VEX)"
    ),
    404: "project not found; create it first or allow --auto-create",
    413: "the document is larger than the server accepts",
}


@dataclass(frozen=True, slots=True)
class UploadResult:
    """What one upload did."""

    kind: str  # bom | vex
    project: str
    version: str
    token: str | None
    processed: bool = False


class DependencyTrackClient:
    """Uploads CycloneDX documents to one Dependency-Track server."""

    def __init__(
        self,
        url: str,
        api_key: str,
        *,
        http: HttpClient | None = None,
        poll_interval: float = 2.0,
        sleep: Callable[[float], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not api_key.strip():
            raise OutputError(f"no Dependency-Track API key: set {API_KEY_ENV}")
        origin = ScopedOrigin.for_server(url, credentials=True)
        self.base = url.strip().rstrip("/")
        self.http = http or HttpClient(timeout=120.0, retries=2)
        self.http.allow(origin)  # this client only; scans never see the server
        self._headers = {"X-Api-Key": api_key.strip()}
        self.poll_interval = poll_interval
        self._sleep = sleep or time.sleep
        self._clock = clock or time.monotonic

    def __enter__(self) -> DependencyTrackClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.http.close()

    # -- documents ---------------------------------------------------------------------
    @staticmethod
    def read_document(path: Path, kind: str) -> bytes:
        """Read a CycloneDX JSON file, refusing anything that is not one."""
        try:
            size = path.stat().st_size
            if size > MAX_DOCUMENT_BYTES:
                raise OutputError(f"{path} is too large to upload ({size} bytes)")
            data = path.read_bytes()
        except OSError as exc:
            raise OutputError(f"cannot read {kind} {path}: {exc}") from exc
        try:
            doc = json.loads(data)
        except (ValueError, UnicodeDecodeError) as exc:
            raise OutputError(f"{path} is not JSON: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
            raise OutputError(f"{path} is not a CycloneDX JSON document")
        if kind == "vex" and not doc.get("vulnerabilities"):
            raise OutputError(f"{path} has no vulnerabilities to upload as VEX")
        return data

    @staticmethod
    def check_project(project: str, version: str) -> None:
        for label, value in (("project", project), ("version", version)):
            if not value.strip() or len(value) > MAX_NAME or _CONTROL.search(value):
                raise OutputError(
                    f"invalid {label} name: 1-{MAX_NAME} printable characters required"
                )

    # -- API calls -----------------------------------------------------------------------
    def upload_bom(
        self, bom: bytes, project: str, version: str, *, auto_create: bool = True
    ) -> UploadResult:
        """Upload ``bom``; returns its processing token."""
        self.check_project(project, version)
        body = {
            "projectName": project,
            "projectVersion": version,
            "autoCreate": auto_create,
            "bom": base64.b64encode(bom).decode("ascii"),
        }
        answer = self._put("/api/v1/bom", body, "BOM")
        return UploadResult("bom", project, version, self._token(answer))

    def upload_vex(self, vex: bytes, project: str, version: str) -> UploadResult:
        """Upload a CycloneDX VEX for an existing project version."""
        self.check_project(project, version)
        body = {
            "projectName": project,
            "projectVersion": version,
            "vex": base64.b64encode(vex).decode("ascii"),
        }
        answer = self._put("/api/v1/vex", body, "VEX")
        return UploadResult("vex", project, version, self._token(answer))

    def wait(self, result: UploadResult, timeout: float = 300.0) -> UploadResult:
        """Block until Dependency-Track has processed the upload behind ``result``."""
        if result.token is None:
            return result
        deadline = self._clock() + timeout
        url = f"{self.base}/api/v1/event/token/{result.token}"
        while True:
            try:
                state = self.http.get(url, headers=self._headers).json()
            except (NetworkError, ValueError) as exc:
                raise NetworkError(f"cannot follow Dependency-Track processing: {exc}") from exc
            if isinstance(state, dict) and state.get("processing") is False:
                return UploadResult(
                    result.kind, result.project, result.version, result.token, processed=True
                )
            if self._clock() >= deadline:
                raise NetworkError(
                    f"Dependency-Track is still processing the {result.kind} after {timeout:.0f}s"
                )
            self._sleep(self.poll_interval)

    def _put(self, path: str, body: dict[str, Any], what: str) -> Any:
        try:
            resp = self.http.send_json("PUT", self.base + path, body, headers=self._headers)
        except NetworkError as exc:
            hint = _HINTS.get(exc.status or 0)
            message = f"{what} upload failed: {exc}" + (f" ({hint})" if hint else "")
            raise NetworkError(message, status=exc.status) from exc
        if not resp.content.strip():
            return None
        try:
            return resp.json()
        except ValueError as exc:
            raise NetworkError(f"{what} upload: Dependency-Track answered with non-JSON") from exc

    @staticmethod
    def _token(answer: Any) -> str | None:
        token = answer.get("token") if isinstance(answer, dict) else None
        if token is None:
            return None
        if not isinstance(token, str) or not _TOKEN.match(token):
            raise NetworkError("Dependency-Track answered with a malformed processing token")
        return token
