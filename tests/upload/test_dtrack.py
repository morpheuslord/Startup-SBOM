"""``startup-sbom upload dtrack``: Dependency-Track client against a fake server."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from startup_sbom import cli
from startup_sbom.errors import NetworkError, OutputError
from startup_sbom.net import HttpClient
from startup_sbom.upload import dtrack
from startup_sbom.upload.dtrack import API_KEY_ENV, DependencyTrackClient, UploadResult

URL = "https://dtrack.example.com:8443/base"
KEY = "odt_test_key"
TOKEN = "5f3a2b1c-0d4e-4f6a-8b9c-0123456789ab"  # noqa: S105 - a processing token
runner = CliRunner()


class FakeDependencyTrack:
    """Answers the three endpoints the client uses, like Dependency-Track 4.x."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.bodies: list[dict[str, Any]] = []
        self.processing_polls = 2  # answers "processing: true" this many times first
        self.status: dict[str, int] = {}  # path -> forced HTTP status
        self.answer: dict[str, Any] = {}  # path -> forced JSON answer (or bytes)
        self.projects: set[tuple[str, str]] = set()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path.removeprefix("/base")
        if request.headers.get("x-api-key") != KEY:
            return httpx.Response(401)
        if path in self.status:
            return httpx.Response(self.status[path])
        if path in self.answer:
            raw = self.answer[path]
            return httpx.Response(200, content=raw if isinstance(raw, bytes) else json.dumps(raw))
        if request.method == "PUT" and path == "/api/v1/bom":
            body = json.loads(request.content)
            self.bodies.append(body)
            json.loads(base64.b64decode(body["bom"]))
            if not body.get("autoCreate"):
                return httpx.Response(404)
            self.projects.add((body["projectName"], body["projectVersion"]))
            return httpx.Response(200, json={"token": TOKEN})
        if request.method == "GET" and path == f"/api/v1/event/token/{TOKEN}":
            self.processing_polls -= 1
            return httpx.Response(200, json={"processing": self.processing_polls >= 0})
        if request.method == "PUT" and path == "/api/v1/vex":
            body = json.loads(request.content)
            self.bodies.append(body)
            if (body["projectName"], body["projectVersion"]) not in self.projects:
                return httpx.Response(404)
            return httpx.Response(200, json={"token": TOKEN})
        return httpx.Response(405)


@pytest.fixture
def server() -> FakeDependencyTrack:
    return FakeDependencyTrack()


@pytest.fixture
def client(server: FakeDependencyTrack, tmp_path: Path) -> DependencyTrackClient:
    http = HttpClient(
        cache_dir=tmp_path, retries=0, transport=httpx.MockTransport(server), user_url=URL
    )
    return DependencyTrackClient(URL, KEY, http=http, sleep=lambda _s: None)


def _cdx(tmp_path: Path, name: str = "sbom.cdx.json", **extra: Any) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", **extra}))
    return path


# --------------------------------------------------------------------------- client
def test_upload_bom_and_vex(client: DependencyTrackClient, server: FakeDependencyTrack) -> None:
    bom = b'{"bomFormat": "CycloneDX"}'
    result = client.upload_bom(bom, "shop", "1.2.3")
    assert result == UploadResult("bom", "shop", "1.2.3", TOKEN)
    body = server.bodies[0]
    assert body["projectName"] == "shop"
    assert body["autoCreate"] is True
    assert base64.b64decode(body["bom"]) == bom
    done = client.wait(result)
    assert done.processed
    assert server.processing_polls == -1  # polled until processing became false
    vex = client.upload_vex(b'{"bomFormat": "CycloneDX"}', "shop", "1.2.3")
    assert vex.kind == "vex"
    put = [r for r in server.requests if r.method == "PUT"]
    assert [r.url.path for r in put] == ["/base/api/v1/bom", "/base/api/v1/vex"]
    assert all(r.headers["x-api-key"] == KEY for r in server.requests)
    assert all(r.url.scheme == "https" for r in server.requests)


def test_no_auto_create_reports_missing_project(client: DependencyTrackClient) -> None:
    with pytest.raises(NetworkError, match="project not found") as err:
        client.upload_bom(b"{}", "shop", "1", auto_create=False)
    assert err.value.status == 404


@pytest.mark.parametrize(
    ("status", "hint"),
    [
        (400, "CycloneDX JSON"),
        (401, API_KEY_ENV),
        (403, "BOM_UPLOAD"),
        (413, "larger than"),
        (418, "HTTP 418"),
    ],
)
def test_refusals_carry_a_hint(
    client: DependencyTrackClient, server: FakeDependencyTrack, status: int, hint: str
) -> None:
    server.status["/api/v1/bom"] = status
    with pytest.raises(NetworkError, match=hint):
        client.upload_bom(b"{}", "shop", "1")


def test_wrong_key_is_401(server: FakeDependencyTrack, tmp_path: Path) -> None:
    http = HttpClient(
        cache_dir=tmp_path, retries=0, transport=httpx.MockTransport(server), user_url=URL
    )
    wrong = DependencyTrackClient(URL, "nope", http=http)
    with pytest.raises(NetworkError, match="refused the API key"):
        wrong.upload_bom(b"{}", "shop", "1")


def test_wait_times_out(client: DependencyTrackClient, server: FakeDependencyTrack) -> None:
    server.processing_polls = 10**6
    ticks = iter(range(1000))
    client._clock = lambda: float(next(ticks))
    with pytest.raises(NetworkError, match="still processing"):
        client.wait(UploadResult("bom", "p", "v", TOKEN), timeout=5)


def test_wait_without_token_returns_at_once(client: DependencyTrackClient) -> None:
    result = UploadResult("bom", "p", "v", None)
    assert client.wait(result) is result


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"token": "../../admin"}, "malformed"),
        ({"token": 42}, "malformed"),
        (b"<html>proxy error</html>", "non-JSON"),
    ],
)
def test_hostile_server_answers(
    client: DependencyTrackClient, server: FakeDependencyTrack, answer: Any, message: str
) -> None:
    server.answer["/api/v1/bom"] = answer
    with pytest.raises(NetworkError, match=message):
        client.upload_bom(b"{}", "shop", "1")


def test_empty_or_tokenless_answers(
    client: DependencyTrackClient, server: FakeDependencyTrack
) -> None:
    server.answer["/api/v1/bom"] = b""
    assert client.upload_bom(b"{}", "shop", "1").token is None
    server.answer["/api/v1/bom"] = {"other": 1}
    assert client.upload_bom(b"{}", "shop", "1").token is None
    server.answer[f"/api/v1/event/token/{TOKEN}"] = b"not json"
    with pytest.raises(NetworkError, match="cannot follow"):
        client.wait(UploadResult("bom", "p", "v", TOKEN))


@pytest.mark.parametrize(
    ("project", "version"),
    [("", "1"), ("   ", "1"), ("p", ""), ("p\nq", "1"), ("p", "1\x00"), ("x" * 256, "1")],
)
def test_bad_project_names(client: DependencyTrackClient, project: str, version: str) -> None:
    with pytest.raises(OutputError, match="invalid"):
        client.upload_bom(b"{}", project, version)


def test_constructor_refuses_bad_config() -> None:
    with pytest.raises(OutputError, match=API_KEY_ENV):
        DependencyTrackClient(URL, "  ")
    with pytest.raises(NetworkError, match="https://"):
        DependencyTrackClient("http://dtrack.example.com", KEY)
    with pytest.raises(NetworkError, match="credentials"):
        DependencyTrackClient("https://a:b@dtrack.example.com", KEY)


# --------------------------------------------------------------------------- documents
def test_read_document_accepts_cyclonedx(tmp_path: Path) -> None:
    path = _cdx(tmp_path)
    assert DependencyTrackClient.read_document(path, "bom") == path.read_bytes()
    vex = _cdx(tmp_path, "vex.cdx.json", vulnerabilities=[{"id": "CVE-1"}])
    assert DependencyTrackClient.read_document(vex, "vex")


@pytest.mark.parametrize(
    ("content", "kind", "message"),
    [
        (b"not json", "bom", "not JSON"),
        (b"\xff\xfe\x00", "bom", "not JSON"),
        (b"[1, 2]", "bom", "not a CycloneDX"),
        (b'{"spdxVersion": "SPDX-2.3"}', "bom", "not a CycloneDX"),
        (b'{"bomFormat": "CycloneDX"}', "vex", "no vulnerabilities"),
        (b'{"bomFormat": "CycloneDX", "vulnerabilities": []}', "vex", "no vulnerabilities"),
    ],
)
def test_read_document_refuses(tmp_path: Path, content: bytes, kind: str, message: str) -> None:
    path = tmp_path / "doc.json"
    path.write_bytes(content)
    with pytest.raises(OutputError, match=message):
        DependencyTrackClient.read_document(path, kind)


def test_read_document_missing_and_huge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(OutputError, match="cannot read"):
        DependencyTrackClient.read_document(tmp_path / "missing.json", "bom")
    monkeypatch.setattr(dtrack, "MAX_DOCUMENT_BYTES", 10)
    with pytest.raises(OutputError, match="too large"):
        DependencyTrackClient.read_document(_cdx(tmp_path), "bom")


# --------------------------------------------------------------------------- CLI
@pytest.fixture
def cli_server(
    server: FakeDependencyTrack, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> FakeDependencyTrack:
    def http_factory(**kw: Any) -> HttpClient:
        return HttpClient(cache_dir=tmp_path, transport=httpx.MockTransport(server), **kw)

    monkeypatch.setattr(dtrack, "HttpClient", http_factory)
    monkeypatch.setattr(dtrack.time, "sleep", lambda _s: None)
    monkeypatch.setenv(API_KEY_ENV, KEY)
    return server


def _upload(*args: str) -> Any:
    return runner.invoke(
        cli.app, ["upload", "dtrack", "--url", URL, "--project", "shop", "--version", "1", *args]
    )


def test_cli_uploads_bom_and_vex(cli_server: FakeDependencyTrack, tmp_path: Path) -> None:
    bom = _cdx(tmp_path)
    vex = _cdx(tmp_path, "vex.cdx.json", vulnerabilities=[{"id": "CVE-1"}])
    result = _upload("--bom", str(bom), "--vex", str(vex))
    assert result.exit_code == 0, result.output
    assert "uploaded BOM to shop 1" in result.output
    assert "BOM processed" in result.output
    assert "uploaded VEX to shop 1" in result.output
    assert KEY not in result.output


def test_cli_wait_flag(cli_server: FakeDependencyTrack, tmp_path: Path) -> None:
    result = _upload("--bom", str(_cdx(tmp_path)), "--wait")
    assert result.exit_code == 0, result.output
    assert "BOM processed" in result.output
    result = _upload("--bom", str(_cdx(tmp_path)))
    assert "BOM processed" not in result.output


@pytest.mark.parametrize(
    ("args", "env_key", "message"),
    [
        (["--url", "http://dtrack.example.com"], KEY, "https://"),
        ([], "", API_KEY_ENV),
        (["--bom", "missing.json"], KEY, "cannot read"),
        (["--project", "a\x01b"], KEY, "invalid project"),
    ],
)
def test_cli_usage_errors(
    cli_server: FakeDependencyTrack,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    args: list[str],
    env_key: str,
    message: str,
) -> None:
    monkeypatch.setenv(API_KEY_ENV, env_key)
    monkeypatch.chdir(tmp_path)
    if "--bom" not in args:
        args = [*args, "--bom", str(_cdx(tmp_path))]
    result = _upload(*args)
    assert result.exit_code == 2, result.output
    assert message in result.output
    assert cli_server.requests == []  # nothing was sent


def test_cli_server_refusal_exits_3(
    cli_server: FakeDependencyTrack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli_server.status["/api/v1/bom"] = 403
    argv = ["startup-sbom", "upload", "dtrack", "--url", URL, "--project", "p", "--version",
            "1", "--bom", str(_cdx(tmp_path))]  # fmt: skip
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == cli.EXIT_INTERNAL
    assert "BOM_UPLOAD" in capsys.readouterr().err
