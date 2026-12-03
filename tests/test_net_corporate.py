"""Corporate networks: proxies, TLS-inspecting CAs, the structured allow-list, downloads."""

from __future__ import annotations

import builtins
import ssl
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from startup_sbom.errors import NetworkError
from startup_sbom.net import (
    ALLOWED_HOSTS,
    ALLOWED_PATH_PREFIXES,
    ENDPOINTS,
    MAX_RESPONSE_BYTES,
    HttpClient,
    TlsTrust,
    cache_source,
    url_allowed,
)

pytest.importorskip("cryptography")
from tlsproxy import InspectingProxy, InspectionCA

#: A ttl every cached copy is older than. ttl=0 is not enough: on a coarse clock
#: (Windows) a copy fetched a moment ago has age 0, which is not older than 0.
EXPIRED = -1.0

OSV_URL = "https://api.osv.dev/v1/vulns/GHSA-test"
PROXY_VARS = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "STARTUP_SBOM_CA_BUNDLE",
    "STARTUP_SBOM_SYSTEM_TRUST",
)


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for var in PROXY_VARS:
        monkeypatch.delenv(var, raising=False)
    return monkeypatch


@pytest.fixture
def inspection_ca(tmp_path: Path) -> InspectionCA:
    return InspectionCA.create(tmp_path / "pki", ["api.osv.dev", "www.cisa.gov"])


@pytest.fixture
def proxy(inspection_ca: InspectionCA, clean_env: pytest.MonkeyPatch) -> Iterator[InspectingProxy]:
    with InspectingProxy(inspection_ca) as p:
        clean_env.setenv("HTTPS_PROXY", p.url)
        yield p


def _client(tmp_path: Path, **kw: Any) -> HttpClient:
    return HttpClient(cache_dir=tmp_path / "cache", retries=0, timeout=10.0, **kw)


# --------------------------------------------------------------------------- allow-list data
def test_endpoints_are_the_single_source_of_the_allow_list() -> None:
    hosts = {e.host for e in ENDPOINTS if not e.paths}
    assert hosts == set(ALLOWED_HOSTS)
    prefixed = {e.host for e in ENDPOINTS if e.paths}
    assert set(ALLOWED_PATH_PREFIXES) == prefixed
    # a host is either open or path-restricted, never both
    assert not hosts & prefixed
    for e in ENDPOINTS:
        assert e.purpose.strip()
        assert e.enabled_by.strip()
        assert e.host == e.host.lower()
        assert "/" not in e.host
        assert ":" not in e.host
        for path in e.paths:
            assert path.startswith("/")
            assert ".." not in path
            assert url_allowed(f"https://{e.host}{path}")
    assert len({(e.host, e.paths) for e in ENDPOINTS}) == len(ENDPOINTS)


def test_bulk_export_host_is_allowed() -> None:
    assert url_allowed("https://osv-vulnerabilities.storage.googleapis.com/Red%20Hat/all.zip")


@pytest.mark.parametrize(
    ("key", "source"),
    [
        ("https://www.cisa.gov/feed.json", "www.cisa.gov"),
        ("osv-vuln:GHSA-1@2026", "osv-vuln"),
        ("osv-query:Debian:12\x00bash\x005.2", "osv-query"),
        ("plain", "plain"),
        ("https://", "?"),
    ],
)
def test_cache_source(key: str, source: str) -> None:
    assert cache_source(key) == source


# --------------------------------------------------------------------------- proxies + CAs
def test_proxy_with_ca_bundle_reaches_host_through_inspection(
    tmp_path: Path, proxy: InspectingProxy, inspection_ca: InspectionCA
) -> None:
    with _client(tmp_path, trust=TlsTrust(ca_bundle=inspection_ca.ca_pem)) as http:
        assert http.get(OSV_URL).json() == {"ok": True}
    assert proxy.connects == ["api.osv.dev:443"]
    assert proxy.requests == ["GET /v1/vulns/GHSA-test HTTP/1.1"]


def test_proxy_without_trusting_the_inspection_ca_is_refused(
    tmp_path: Path, proxy: InspectingProxy
) -> None:
    with _client(tmp_path) as http, pytest.raises(NetworkError, match=r"api\.osv\.dev"):
        http.get(OSV_URL)
    assert proxy.connects == ["api.osv.dev:443"]
    assert proxy.requests == []  # nothing was sent over the untrusted tunnel


def test_ca_bundle_from_environment(
    tmp_path: Path,
    proxy: InspectingProxy,
    inspection_ca: InspectionCA,
    clean_env: pytest.MonkeyPatch,
) -> None:
    clean_env.setenv("STARTUP_SBOM_CA_BUNDLE", str(inspection_ca.ca_pem))
    with _client(tmp_path) as http:
        assert http.trust.ca_bundle == inspection_ca.ca_pem
        assert http.get(OSV_URL).json() == {"ok": True}


def test_ssl_cert_file_is_honoured_by_default_trust(
    tmp_path: Path,
    proxy: InspectingProxy,
    inspection_ca: InspectionCA,
    clean_env: pytest.MonkeyPatch,
) -> None:
    clean_env.setenv("SSL_CERT_FILE", str(inspection_ca.ca_pem))
    with _client(tmp_path) as http:
        assert http.get(OSV_URL).json() == {"ok": True}


def test_system_trust_plus_bundle_through_proxy(
    tmp_path: Path, proxy: InspectingProxy, inspection_ca: InspectionCA
) -> None:
    pytest.importorskip("truststore")
    trust = TlsTrust(ca_bundle=inspection_ca.ca_pem, system=True)
    with _client(tmp_path, trust=trust) as http:
        assert http.get(OSV_URL).json() == {"ok": True}


def test_allow_list_applies_before_the_proxy(tmp_path: Path, proxy: InspectingProxy) -> None:
    with _client(tmp_path) as http, pytest.raises(NetworkError, match="non-allow-listed"):
        http.get("https://evil.example.com/")
    assert proxy.connects == []


def test_no_proxy_bypasses_the_proxy(
    tmp_path: Path, proxy: InspectingProxy, clean_env: pytest.MonkeyPatch
) -> None:
    clean_env.setenv("NO_PROXY", "api.osv.dev")
    with _client(tmp_path) as http:
        # httpx picks the transport per URL from the environment; inspect, do not dial
        direct = http.client._transport_for_url(httpx.URL(OSV_URL))
        proxied = http.client._transport_for_url(httpx.URL("https://www.cisa.gov/"))
        assert direct is http.client._transport
        assert proxied is not http.client._transport


def test_mock_transport_ignores_proxy_env(tmp_path: Path, clean_env: pytest.MonkeyPatch) -> None:
    clean_env.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={})

    with _client(tmp_path, transport=httpx.MockTransport(handler)) as http:
        http.get(OSV_URL)
    assert seen == [OSV_URL]


# --------------------------------------------------------------------------- TlsTrust
@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({}, TlsTrust()),
        ({"STARTUP_SBOM_CA_BUNDLE": "  "}, TlsTrust()),
        ({"STARTUP_SBOM_CA_BUNDLE": "/x/ca.pem"}, TlsTrust(Path("/x/ca.pem"))),
        ({"STARTUP_SBOM_SYSTEM_TRUST": "1"}, TlsTrust(system=True)),
        ({"STARTUP_SBOM_SYSTEM_TRUST": "Yes"}, TlsTrust(system=True)),
        ({"STARTUP_SBOM_SYSTEM_TRUST": "0"}, TlsTrust()),
        ({"STARTUP_SBOM_SYSTEM_TRUST": "nonsense"}, TlsTrust()),
    ],
)
def test_trust_from_env(env: dict[str, str], expected: TlsTrust) -> None:
    assert TlsTrust.from_env(env) == expected


def test_flags_override_env() -> None:
    base = TlsTrust.from_env({"STARTUP_SBOM_CA_BUNDLE": "/env.pem"})
    assert base.override(ca_bundle=Path("/flag.pem")).ca_bundle == Path("/flag.pem")
    assert base.override().ca_bundle == Path("/env.pem")
    assert base.override(system=True).system


def test_default_trust_is_plain_verification() -> None:
    assert TlsTrust().ssl_context() is True


def test_ca_bundle_context_verifies(inspection_ca: InspectionCA) -> None:
    ctx = TlsTrust(ca_bundle=inspection_ca.ca_pem).ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname


@pytest.mark.parametrize("kind", ["missing", "directory", "garbage", "empty", "key-only"])
def test_bad_ca_bundle_is_refused(tmp_path: Path, inspection_ca: InspectionCA, kind: str) -> None:
    path = tmp_path / "bundle.pem"
    if kind == "directory":
        path.mkdir()
    elif kind == "garbage":
        path.write_bytes(b"\x00\xffnot a certificate" * 50)
    elif kind == "empty":
        path.write_bytes(b"")
    elif kind == "key-only":
        path.write_bytes(inspection_ca.key_pem.read_bytes())
    with pytest.raises(NetworkError, match="CA bundle"):
        TlsTrust(ca_bundle=path).ssl_context()


def test_bad_bundle_fails_on_first_request_not_silently(tmp_path: Path) -> None:
    http = _client(tmp_path, trust=TlsTrust(ca_bundle=tmp_path / "nope.pem"))
    with pytest.raises(NetworkError, match="CA bundle"):
        http.get(OSV_URL)


def test_system_trust_without_truststore(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "truststore":
            raise ImportError("no truststore")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(NetworkError, match="system-trust"):
        TlsTrust(system=True).ssl_context()


def test_system_trust_context_verifies() -> None:
    pytest.importorskip("truststore")
    ctx = TlsTrust(system=True).ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname


def test_no_option_can_disable_verification() -> None:
    # the only knobs are where trust anchors come from; there is no 'insecure' field
    assert set(TlsTrust.__slots__) == {"ca_bundle", "system"}


# --------------------------------------------------------------------------- responses
ZIP_URL = "https://osv-vulnerabilities.storage.googleapis.com/Alpine/all.zip"


class _Server:
    def __init__(self, body: bytes = b"PK-bulk", etag: str = '"v1"') -> None:
        self.body = body
        self.etag = etag
        self.status = 200
        self.calls: list[dict[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(dict(request.headers))
        if self.status != 200:
            return httpx.Response(self.status)
        if request.headers.get("if-none-match") == self.etag:
            return httpx.Response(304)
        return httpx.Response(200, content=self.body, headers={"ETag": self.etag})


def test_download_streams_into_cache_and_revalidates(tmp_path: Path) -> None:
    server = _Server()
    with _client(tmp_path, transport=httpx.MockTransport(server)) as http:
        path, stale = http.download(ZIP_URL, ttl=3600)
        assert (path.read_bytes(), stale) == (b"PK-bulk", False)
        assert http.cache_meta(ZIP_URL)["source"] == "osv-vulnerabilities.storage.googleapis.com"
        # fresh: no request
        assert http.download(ZIP_URL, ttl=3600) == (path, False)
        assert len(server.calls) == 1
        # expired: conditional request, 304 keeps the file
        assert http.download(ZIP_URL, ttl=EXPIRED) == (path, False)
        assert server.calls[-1]["if-none-match"] == '"v1"'
        # changed upstream
        server.body, server.etag = b"PK-new", '"v2"'
        path2, _ = http.download(ZIP_URL, ttl=0)
        assert path2.read_bytes() == b"PK-new"
    leftovers = list((tmp_path / "cache").rglob(".tmp-*"))
    assert leftovers == []


def test_download_offline(tmp_path: Path) -> None:
    server = _Server()
    with _client(tmp_path, transport=httpx.MockTransport(server)) as http:
        http.download(ZIP_URL, ttl=0)
    offline = HttpClient(offline=True, cache_dir=tmp_path / "cache")
    path, stale = offline.download(ZIP_URL, ttl=EXPIRED)
    assert path.read_bytes() == b"PK-bulk"
    assert stale
    with pytest.raises(NetworkError, match="offline"):
        offline.download(ZIP_URL.replace("Alpine", "Debian"), ttl=0)


@pytest.mark.parametrize("status", [404, 403, 500])
def test_download_errors(tmp_path: Path, status: int) -> None:
    server = _Server()
    with _client(tmp_path, transport=httpx.MockTransport(server)) as http:
        server.status = status
        with pytest.raises(NetworkError):
            http.download(ZIP_URL, ttl=0)
        # a stale copy is served when the refresh fails
        server.status = 200
        good, _ = http.download(ZIP_URL, ttl=0)
        server.status = status
        assert http.download(ZIP_URL, ttl=EXPIRED) == (good, True)
        assert good.read_bytes() == b"PK-bulk"  # the failed attempt left it intact


def test_download_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("startup_sbom.net.MAX_DOWNLOAD_BYTES", 10)
    server = _Server(body=b"x" * 11)
    with _client(tmp_path, transport=httpx.MockTransport(server)) as http:
        with pytest.raises(NetworkError, match="too large"):
            http.download(ZIP_URL, ttl=0)
        assert http.cache_meta(ZIP_URL) is None
    assert [p for p in (tmp_path / "cache").rglob("*") if p.is_file()] == []


def test_response_size_cap_is_enforced_while_streaming(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert MAX_RESPONSE_BYTES > 0
    monkeypatch.setattr("startup_sbom.net.MAX_RESPONSE_BYTES", 16)

    def endless() -> Iterator[bytes]:
        for _ in range(1000):
            yield b"y" * 8

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=endless())

    with (
        _client(tmp_path, transport=httpx.MockTransport(handler)) as http,
        pytest.raises(NetworkError, match="too large"),
    ):
        http.get(OSV_URL)


def test_compressed_responses_are_decoded_once(tmp_path: Path) -> None:
    import gzip

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=gzip.compress(b'{"a": 1}'), headers={"Content-Encoding": "gzip"}
        )

    with _client(tmp_path, transport=httpx.MockTransport(handler)) as http:
        assert http.get(OSV_URL, ttl=60).json() == {"a": 1}
        assert http.get(OSV_URL, ttl=60).json() == {"a": 1}  # from cache
