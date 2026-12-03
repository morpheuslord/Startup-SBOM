"""net.py allow-list: hosts, path prefixes for shared code hosts, host-bound credentials."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from startup_sbom.errors import NetworkError
from startup_sbom.net import (
    ALLOWED_HOSTS,
    SIGSTORE_HOSTS,
    HttpClient,
    ScopedOrigin,
    auth_headers,
    redirect_allowed,
    url_allowed,
)

MSF_URL = (
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/"
    "modules_metadata_base.json"
)
POC_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/2024/CVE-2024-6387.json"
EDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"


# --------------------------------------------------------------------------- url_allowed
@pytest.mark.parametrize(
    "url",
    [
        "https://api.osv.dev/v1/querybatch",
        "https://cveawg.mitre.org/api/cve/CVE-2024-6387",
        "https://ubuntu.com/security/cves/CVE-2024-6387.json",
        "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-6387.json",
        "https://api.github.com/advisories?cve_id=CVE-2024-6387",
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-6387",
        MSF_URL,
        POC_URL,
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json",
        EDB_URL,
    ],
)
def test_url_allowed(url: str) -> None:
    assert url_allowed(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://api.osv.dev/v1/querybatch",  # not https
        "https://api.osv.dev:8443/v1/querybatch",  # non-default port
        "https://user@api.osv.dev/v1/querybatch",  # userinfo
        "https://evil.example.com/",  # unknown host
        "https://api.osv.dev.evil.example.com/",  # suffix spoof
        "https://raw.githubusercontent.com/attacker/repo/main/payload.json",  # wrong repo
        "https://raw.githubusercontent.com/",  # no path
        "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/../evil/x.json",
        "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/%2e%2e/x.json",
        "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master\\evil",
        "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/masterX/2024/x.json",
        "https://gitlab.com/attacker/exploitdb/-/raw/main/files_exploits.csv",
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv/extra",
    ],
)
def test_url_refused(url: str) -> None:
    assert not url_allowed(url)


def test_prefix_dir_vs_exact_file() -> None:
    # directory prefixes admit children; file entries are exact matches only
    assert url_allowed(POC_URL)
    assert url_allowed(
        "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/2021/a.json"
    )
    assert not url_allowed(MSF_URL + ".evil")


# --------------------------------------------------------------------------- auth headers
def test_auth_headers_bound_to_their_hosts() -> None:
    env = {"GITHUB_TOKEN": "ghp_test", "NVD_API_KEY": "nvd_test"}
    assert auth_headers("https://api.github.com/advisories", env) == {
        "Authorization": "Bearer ghp_test"
    }
    assert auth_headers("https://services.nvd.nist.gov/rest/json/cves/2.0", env) == {
        "apiKey": "nvd_test"
    }
    # the binding is per host: nothing leaks to any other host, allow-listed or not
    for url in ("https://ubuntu.com/security/x.json", MSF_URL, "https://evil.example.com/"):
        assert auth_headers(url, env) == {}
    assert auth_headers("https://api.github.com/advisories", {"GITHUB_TOKEN": "  "}) == {}
    assert auth_headers("https://api.github.com/advisories", {}) == {}


def _client(tmp_path: Path, handler: httpx.MockTransport) -> HttpClient:
    return HttpClient(cache_dir=tmp_path, retries=0, transport=handler)


def test_client_refuses_credential_header_to_wrong_host(tmp_path: Path) -> None:
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={}))
    with _client(tmp_path, transport) as http:
        with pytest.raises(NetworkError, match="credential header"):
            http.get("https://ubuntu.com/x.json", headers={"Authorization": "Bearer leak"})
        with pytest.raises(NetworkError, match="credential header"):
            http.get(MSF_URL, headers={"authorization": "Bearer leak"})  # case-insensitive
        with pytest.raises(NetworkError, match="credential header"):
            http.get("https://cveawg.mitre.org/api/cve/x", headers={"apiKey": "leak"})
        # bound hosts still accept their own credential
        resp = http.get("https://api.github.com/advisories", headers={"Authorization": "Bearer t"})
        assert resp.status == 200


def test_client_enforces_allow_list(tmp_path: Path) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    with _client(tmp_path, httpx.MockTransport(handler)) as http:
        assert http.get(POC_URL).json() == {"ok": True}
        with pytest.raises(NetworkError, match="non-allow-listed"):
            http.get("https://raw.githubusercontent.com/attacker/repo/main/x.json")
        with pytest.raises(NetworkError, match="non-allow-listed"):
            http.get("http://api.osv.dev/v1/query")
    assert seen == [POC_URL]  # the refused URLs never reached the transport


def test_allow_list_is_closed_over_expected_hosts() -> None:
    # intel's structured feeds are present; nothing generic (github.com, pypi, ...) is
    assert {"cveawg.mitre.org", "ubuntu.com", "access.redhat.com", "api.github.com"} <= set(
        ALLOWED_HOSTS
    )
    assert "github.com" not in ALLOWED_HOSTS
    assert "raw.githubusercontent.com" not in ALLOWED_HOSTS  # path-prefixed, not blanket
    assert "gitlab.com" not in ALLOWED_HOSTS


# --------------------------------------------------------------------------- scoped origins
REG = ScopedOrigin("reg.example.com", 5000, ("/v2/",), credentials=True)
REALM = ScopedOrigin("auth.example.com", None, ("/token",))


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://reg.example.com:5000/v2/lab/app/manifests/1.0", True),
        ("https://reg.example.com:5000/v2/", True),
        ("https://auth.example.com/token", True),
        ("https://auth.example.com:443/token", True),
        ("https://auth.example.com/token/extra", False),  # exact path only
        ("https://auth.example.com/tokens", False),
        ("https://reg.example.com/v2/x", False),  # other port
        ("https://reg.example.com:5001/v2/x", False),
        ("http://reg.example.com:5000/v2/x", False),  # never plain HTTP
        ("https://u:p@reg.example.com:5000/v2/x", False),
        ("https://reg.example.com:5000/v3/x", False),
        ("https://reg.example.com:5000/v2/../admin", False),
        ("https://reg.example.com:5000/v2/%2e%2e/admin", False),
        ("https://reg.example.com:5000/v2\\x", False),
        ("https://evil.reg.example.com:5000/v2/x", False),
        ("https://api.osv.dev/v1/query", True),  # the global list still applies
    ],
)
def test_url_allowed_with_scoped_origins(url: str, ok: bool) -> None:
    assert url_allowed(url, [REG, REALM]) is ok


def test_scoped_origins_are_never_global() -> None:
    assert not url_allowed("https://reg.example.com:5000/v2/x")
    first, second = HttpClient(), HttpClient()
    first.allow(REG)
    first.allow(REG)
    assert first.scoped == [REG]
    assert second.scoped == []


@pytest.mark.parametrize(
    ("target", "ok"),
    [
        ("https://production.cloudflare.docker.com/registry-v2/blobs/x/data?sig=%2F", True),
        ("https://bucket.s3.amazonaws.com:443/x", True),
        ("https://reg.example.com:5000/elsewhere", True),  # the registry's own port
        ("https://10.0.0.5/x", True),  # private storage is legitimate on-prem
        ("https://cdn.example.com:8443/x", False),
        ("http://cdn.example.com/x", False),
        ("https://user@cdn.example.com/x", False),
        ("https://169.254.169.254/latest/meta-data", False),
        ("https://[fe80::1]/x", False),
        ("https://0.0.0.0/x", False),
        ("https://224.0.0.1/x", False),
        ("file:///etc/passwd", False),
        ("https:///nohost", False),
    ],
)
def test_redirect_allowed(target: str, ok: bool) -> None:
    assert redirect_allowed("https://reg.example.com:5000/v2/x/blobs/sha256:a", target) is ok


def _scoped_client(handler: Callable[[httpx.Request], httpx.Response]) -> HttpClient:
    http = HttpClient(transport=httpx.MockTransport(handler), retries=0)
    http.allow(REG)
    http.allow(REALM)
    return http


def test_credentials_only_to_credential_origins() -> None:
    with _scoped_client(lambda _r: httpx.Response(200)) as http:
        auth = {"Authorization": "Bearer t"}
        assert http.send("GET", "https://reg.example.com:5000/v2/", headers=auth).status_code == 200
        with pytest.raises(NetworkError, match="credential header"):
            http.send("GET", "https://auth.example.com/token", headers=auth)
        with pytest.raises(NetworkError, match="credential header"):
            http.send("GET", "https://api.osv.dev/v1/query", headers=auth)


def test_send_follows_redirects_without_credentials() -> None:
    seen: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((str(request.url), request.headers.get("authorization")))
        if request.url.host == "reg.example.com" and request.url.path.endswith("same"):
            return httpx.Response(307, headers={"Location": "/v2/blob-cross"})
        if request.url.host == "reg.example.com":
            return httpx.Response(302, headers={"Location": "https://cdn.example.com/b?s=1"})
        return httpx.Response(200, content=b"blob")

    url = "https://reg.example.com:5000/v2/blob-same"
    with _scoped_client(handler) as http:
        resp = http.send("GET", url, headers={"Authorization": "Bearer t"}, redirects=3)
        assert resp.content == b"blob"
        # without redirects the caller sees the 3xx itself
        assert http.send("GET", url, redirects=0).status_code == 307
    assert seen[:3] == [
        (url, "Bearer t"),
        ("https://reg.example.com:5000/v2/blob-cross", "Bearer t"),  # same origin keeps it
        ("https://cdn.example.com/b?s=1", None),  # another host never gets it
    ]


@pytest.mark.parametrize(
    ("location", "match"),
    [
        ("http://cdn.example.com/x", "refusing redirect"),
        ("https://169.254.169.254/x", "refusing redirect"),
        ("/v2/loop", "too many redirects"),
    ],
)
def test_send_refuses_bad_redirects(location: str, match: str) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(301, headers={"Location": location})

    with _scoped_client(handler) as http, pytest.raises(NetworkError, match=match):
        http.send("GET", "https://reg.example.com:5000/v2/loop", redirects=2)
    assert len(calls) <= 3
    assert all("169.254" not in c and c.startswith("https://") for c in calls)


def test_send_stream_and_form() -> None:
    bodies: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(request.read())
        return httpx.Response(200, content=b"x" * 10)

    with _scoped_client(handler) as http:
        resp = http.send("POST", "https://auth.example.com/token", data={"a": "1"}, stream=True)
        assert b"".join(resp.iter_bytes()) == b"x" * 10
        resp.close()
    assert bodies == [b"a=1"]
    with HttpClient(offline=True) as off:
        off.allow(REG)
        with pytest.raises(NetworkError, match="offline"):
            off.send("GET", "https://reg.example.com:5000/v2/")
    # vendor VEX feeds are path-prefixed too (SECURITY.md item 6)
    assert {"security.access.redhat.com", "ftp.suse.com"}.isdisjoint(ALLOWED_HOSTS)
    assert url_allowed("https://security.access.redhat.com/data/csaf/v2/vex/changes.csv")
    assert not url_allowed("https://security.access.redhat.com/data/csaf/v2/advisories/x")
    assert url_allowed("https://ftp.suse.com/pub/projects/security/csaf-vex/index.txt")
    assert not url_allowed("https://ftp.suse.com/pub/opensuse/x.rpm")


# --------------------------------------------------------------------------- user-named servers
DT = "https://dtrack.example.com:8443"


@pytest.mark.parametrize(
    ("url", "host", "port", "prefix"),
    [
        ("https://dtrack.example.com", "dtrack.example.com", None, "/"),
        ("https://dtrack.example.com:8443/base/", "dtrack.example.com", 8443, "/base/"),
        ("  https://DTrack.Example.com/base  ", "dtrack.example.com", None, "/base/"),
        ("https://[::1]:9443", "::1", 9443, "/"),
    ],
)
def test_scoped_origin_for_server(url: str, host: str, port: int | None, prefix: str) -> None:
    origin = ScopedOrigin.for_server(url, credentials=True)
    assert (origin.host, origin.port, origin.prefixes) == (host, port, (prefix,))
    assert origin.credentials


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://dtrack.example.com", "https://"),
        ("ftp://dtrack.example.com", "https://"),
        ("dtrack.example.com", "https://"),
        ("https://", "https://"),
        ("https://user:pw@dtrack.example.com", "credentials"),
        ("https://user@dtrack.example.com", "credentials"),
        ("https://dtrack.example.com/?x=1", "query"),
        ("https://dtrack.example.com/#frag", "query"),
        ("https://dtrack.example.com:99999", "invalid"),
        ("https://dtrack.example.com:port", "invalid"),
    ],
)
def test_scoped_origin_for_server_refuses(url: str, message: str) -> None:
    with pytest.raises(NetworkError, match=message):
        ScopedOrigin.for_server(url)


def test_server_origin_allows_only_its_host_port_and_base() -> None:
    scoped = [ScopedOrigin.for_server(DT + "/base", credentials=True)]
    assert url_allowed(DT + "/base/api/v1/bom", scoped)
    assert not url_allowed(DT + "/other/api/v1/bom", scoped)  # outside the base path
    assert not url_allowed("https://dtrack.example.com/base/api/v1/bom", scoped)  # other port
    assert not url_allowed("http://dtrack.example.com:8443/base/x", scoped)  # not https
    assert not url_allowed("https://evil.example.com:8443/base/x", scoped)
    assert not url_allowed(DT + "/base/api/v1/bom")  # never global
    assert url_allowed("https://api.osv.dev/v1/query", scoped)  # the allow-list still holds


def _dt_client(tmp_path: Path, transport: httpx.BaseTransport) -> HttpClient:
    http = HttpClient(cache_dir=tmp_path, retries=0, transport=transport)
    http.allow(ScopedOrigin.for_server(DT, credentials=True))
    return http


def test_api_key_goes_only_to_the_credentialed_server(tmp_path: Path) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("x-api-key", ""))
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    with _dt_client(tmp_path, transport) as http:
        assert http.send_json("PUT", DT + "/api/v1/bom", {}, headers={"X-Api-Key": "k"}).json()
        for url in ("https://api.osv.dev/v1/query", "https://api.github.com/advisories"):
            with pytest.raises(NetworkError, match="credential header"):
                http.get(url, headers={"x-api-key": "leak"})
    with HttpClient(cache_dir=tmp_path, retries=0, transport=transport) as plain:
        plain.allow(ScopedOrigin.for_server(DT))  # reachable, but not for credentials
        with pytest.raises(NetworkError, match="credential header"):
            plain.get(DT + "/x", headers={"X-Api-Key": "leak"})
    assert seen == ["k"]


def test_status_is_kept_on_http_errors(tmp_path: Path) -> None:
    transport = httpx.MockTransport(lambda _r: httpx.Response(403, json={}))
    with _dt_client(tmp_path, transport) as http:
        with pytest.raises(NetworkError) as put_err:
            http.send_json("PUT", DT + "/api/v1/bom", {})
        assert put_err.value.status == 403
        with pytest.raises(NetworkError) as get_err:
            http.get(DT + "/api/v1/event/token/x")
        assert get_err.value.status == 403
    assert NetworkError("plain").status is None


def test_post_json_still_posts(tmp_path: Path) -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        return httpx.Response(200, json={"vulns": []})

    with HttpClient(cache_dir=tmp_path, retries=0, transport=httpx.MockTransport(handler)) as h:
        assert h.post_json("https://api.osv.dev/v1/querybatch", {}).json() == {"vulns": []}
    assert methods == ["POST"]


def test_sigstore_hosts_are_not_in_the_http_allow_list() -> None:
    # sigstore-python does its own I/O; the scan client must never reach these hosts
    assert not SIGSTORE_HOSTS & ALLOWED_HOSTS
    assert all(h.endswith(".sigstore.dev") for h in SIGSTORE_HOSTS)
