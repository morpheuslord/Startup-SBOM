"""net.py allow-list: hosts, path prefixes for shared code hosts, host-bound credentials."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from startup_sbom.errors import NetworkError
from startup_sbom.net import (
    ALLOWED_HOSTS,
    SIGSTORE_HOSTS,
    HttpClient,
    auth_headers,
    url_allowed,
    user_origin,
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


# --------------------------------------------------------------------------- user origin
DT = "https://dtrack.example.com:8443"


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("https://dtrack.example.com", ("dtrack.example.com", 443)),
        ("https://dtrack.example.com:8443/base/", ("dtrack.example.com", 8443)),
        ("  https://DTrack.Example.com  ", ("dtrack.example.com", 443)),
        ("https://[::1]:9443", ("::1", 9443)),
    ],
)
def test_user_origin_parses(url: str, origin: tuple[str, int]) -> None:
    assert user_origin(url) == origin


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
def test_user_origin_refuses(url: str, message: str) -> None:
    with pytest.raises(NetworkError, match=message):
        user_origin(url)


def test_url_allowed_with_a_user_origin() -> None:
    user = user_origin(DT)
    assert url_allowed(DT + "/api/v1/bom", user)
    assert url_allowed("https://dtrack.example.com:8443/", user)
    assert not url_allowed("https://dtrack.example.com/api/v1/bom", user)  # other port
    assert not url_allowed("http://dtrack.example.com:8443/api/v1/bom", user)  # not https
    assert not url_allowed("https://evil.example.com:8443/", user)
    assert not url_allowed("https://u@dtrack.example.com:8443/", user)
    assert not url_allowed(DT + "/api/v1/bom")  # no user origin: never allowed
    assert url_allowed("https://api.osv.dev/v1/query", user)  # the allow-list still holds
    assert not url_allowed("https://api.osv.dev:bad/")


def test_user_origin_is_per_client(tmp_path: Path) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    with HttpClient(cache_dir=tmp_path, retries=0, transport=transport, user_url=DT) as http:
        assert http.send_json("PUT", DT + "/api/v1/bom", {}, headers={"X-Api-Key": "k"}).json()
    # another client: the origin is not allowed
    with _client(tmp_path, transport) as other, pytest.raises(NetworkError, match="non-allow"):
        other.send_json("PUT", DT + "/api/v1/bom", {})
    assert seen == [DT + "/api/v1/bom"]


def test_user_secret_header_goes_only_to_the_user_origin(tmp_path: Path) -> None:
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={}))
    with HttpClient(cache_dir=tmp_path, retries=0, transport=transport, user_url=DT) as http:
        for url in ("https://api.osv.dev/v1/query", "https://api.github.com/advisories"):
            with pytest.raises(NetworkError, match="credential header"):
                http.get(url, headers={"x-api-key": "leak"})
        with pytest.raises(NetworkError, match="credential header"):
            http.get(DT + "/x", headers={"Authorization": "Bearer leak"})  # bound to GitHub
    with _client(tmp_path, transport) as plain, pytest.raises(NetworkError, match="credential"):
        plain.get("https://api.osv.dev/v1/query", headers={"X-Api-Key": "leak"})


def test_status_is_kept_on_http_errors(tmp_path: Path) -> None:
    transport = httpx.MockTransport(lambda _r: httpx.Response(403, json={}))
    with HttpClient(cache_dir=tmp_path, retries=0, transport=transport, user_url=DT) as http:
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

    with _client(tmp_path, httpx.MockTransport(handler)) as http:
        assert http.post_json("https://api.osv.dev/v1/querybatch", {}).json() == {"vulns": []}
    assert methods == ["POST"]


def test_sigstore_hosts_are_not_in_the_http_allow_list() -> None:
    # sigstore-python does its own I/O; the scan client must never reach these hosts
    assert not SIGSTORE_HOSTS & ALLOWED_HOSTS
    assert all(h.endswith(".sigstore.dev") for h in SIGSTORE_HOSTS)
