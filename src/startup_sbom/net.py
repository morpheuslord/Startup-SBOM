"""Hardened HTTP access for remote data sources.

* HTTPS only, to an explicit host allow-list; TLS verification is never disabled.
* Proxies come from ``HTTPS_PROXY`` / ``ALL_PROXY`` / ``NO_PROXY``; extra trust anchors
  from ``--ca-bundle`` / ``STARTUP_SBOM_CA_BUNDLE`` or the OS store (``--system-trust``).
* Explicit timeouts, bounded retries with exponential backoff on 429/5xx.
* Optional on-disk cache with TTL and ETag / Last-Modified revalidation.
* A hard offline mode: no socket is ever opened, only fresh-or-stale cache is served.
* Secrets (API keys) travel in headers only and are never logged.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import ssl
import tempfile
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import platformdirs

from startup_sbom import __version__
from startup_sbom.errors import NetworkError
from startup_sbom.log import ops

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AllowedEndpoint:
    """One allow-listed destination, described for the firewall team.

    ``paths`` empty means any path on the host; otherwise only those paths (a prefix
    ending in ``/`` covers everything below it).
    """

    host: str
    purpose: str
    enabled_by: str
    paths: tuple[str, ...] = ()


#: The single source of truth for outbound HTTPS.  ``startup-sbom net hosts`` prints it
#: and the host list in SECURITY.md is generated from it.
ENDPOINTS: tuple[AllowedEndpoint, ...] = (
    AllowedEndpoint(
        "api.osv.dev",
        "OSV vulnerability queries and records",
        "scan (default --sources osv)",
    ),
    AllowedEndpoint(
        "osv-vulnerabilities.storage.googleapis.com",
        "OSV bulk exports for the offline mirror",
        "db update --osv",
    ),
    AllowedEndpoint(
        "www.cisa.gov",
        "CISA Known Exploited Vulnerabilities catalog",
        "scan (default; off with --no-kev), db update",
    ),
    AllowedEndpoint(
        "epss.empiricalsecurity.com",
        "EPSS daily score file",
        "scan (default; off with --no-epss), db update",
    ),
    AllowedEndpoint(
        "api.first.org",
        "EPSS API fallback when the daily file is unavailable",
        "scan (default; off with --no-epss)",
    ),
    AllowedEndpoint(
        "endoflife.date",
        "Distribution end-of-life dates",
        "scan (default; off with --no-eol), db update --eol",
    ),
    AllowedEndpoint(
        "security.archlinux.org",
        "Arch Linux security tracker (Arch targets only)",
        "scan (default --sources arch), db update --arch",
    ),
    AllowedEndpoint(
        "security.access.redhat.com",
        "Red Hat CSAF VEX index and documents",
        "scan (Red Hat family targets; off with --no-vendor-vex), db update",
        ("/data/csaf/v2/vex/",),
    ),
    AllowedEndpoint(
        "ftp.suse.com",
        "SUSE CSAF VEX index and documents",
        "scan (SUSE family targets; off with --no-vendor-vex), db update",
        ("/pub/projects/security/csaf-vex/",),
    ),
    AllowedEndpoint(
        "services.nvd.nist.gov",
        "NVD CVE API (CPE matching and intel)",
        "scan --sources nvd, --prefetch-intel, intel",
    ),
    AllowedEndpoint("cveawg.mitre.org", "CVE records (CVE Services)", "--prefetch-intel, intel"),
    AllowedEndpoint("ubuntu.com", "Ubuntu CVE records", "--prefetch-intel, intel"),
    AllowedEndpoint("access.redhat.com", "Red Hat CVE records", "--prefetch-intel, intel"),
    AllowedEndpoint("api.github.com", "GitHub security advisories", "--prefetch-intel, intel"),
    AllowedEndpoint(
        "raw.githubusercontent.com",
        "Metasploit module index",
        "--prefetch-intel, intel",
        ("/rapid7/metasploit-framework/master/db/modules_metadata_base.json",),
    ),
    AllowedEndpoint(
        "raw.githubusercontent.com",
        "Nuclei template CVE index",
        "--prefetch-intel, intel",
        ("/projectdiscovery/nuclei-templates/main/cves.json",),
    ),
    AllowedEndpoint(
        "raw.githubusercontent.com",
        "PoC-in-GitHub records",
        "--prefetch-intel, intel",
        ("/nomi-sec/PoC-in-GitHub/master/",),
    ),
    AllowedEndpoint(
        "gitlab.com",
        "Exploit-DB index",
        "--prefetch-intel, intel",
        ("/exploit-database/exploitdb/-/raw/main/files_exploits.csv",),
    ),
)

ALLOWED_HOSTS = frozenset(e.host for e in ENDPOINTS if not e.paths)


def _path_prefixes() -> dict[str, tuple[str, ...]]:
    out: dict[str, tuple[str, ...]] = {}
    for e in ENDPOINTS:
        if e.paths and e.host not in ALLOWED_HOSTS:
            out[e.host] = out.get(e.host, ()) + e.paths
    return out


# General-purpose hosts are allowed only below fixed path prefixes, so the allow-list
# keeps meaning something (anyone can publish under raw.githubusercontent.com).
ALLOWED_PATH_PREFIXES: Mapping[str, tuple[str, ...]] = _path_prefixes()

# Secret-bearing headers and the only hosts they may ever be sent to.
SECRET_HEADER_HOSTS: Mapping[str, frozenset[str]] = {
    "authorization": frozenset({"api.github.com"}),
    "apikey": frozenset({"services.nvd.nist.gov"}),
    "x-api-key": frozenset(),  # Dependency-Track: only ever to the --url ScopedOrigin
}
# Secret headers a ScopedOrigin with ``credentials=True`` may receive.
SCOPED_SECRET_HEADERS = frozenset({"authorization", "x-api-key"})

# The optional ``scan --sign`` path talks to Sigstore's public-good instance through
# sigstore-python's own HTTP stack, not through HttpClient.  The hosts are listed here so
# every host the tool can contact is named in one place (SECURITY.md item 6).
SIGSTORE_HOSTS = frozenset(
    {
        "tuf-repo-cdn.sigstore.dev",
        "fulcio.sigstore.dev",
        "rekor.sigstore.dev",
        "timestamp.sigstore.dev",
        "oauth2.sigstore.dev",
    }
)
# Environment variable -> (bound host, header name, value template).
_ENV_AUTH: tuple[tuple[str, str, str, str], ...] = (
    ("GITHUB_TOKEN", "api.github.com", "Authorization", "Bearer {}"),
    ("NVD_API_KEY", "services.nvd.nist.gov", "apiKey", "{}"),
)


@dataclass(frozen=True, slots=True)
class ScopedOrigin:
    """An extra origin that one :class:`HttpClient` may reach, never added globally.

    Used for endpoints the user names on the command line: the registry of a
    ``registry:`` target and the token service that registry points to, or the
    Dependency-Track server of ``upload dtrack``.  Requests stay HTTPS-only and below
    ``prefixes``; ``credentials`` lets the origin receive an ``Authorization`` or
    ``X-Api-Key`` header.
    """

    host: str
    port: int | None
    prefixes: tuple[str, ...]
    credentials: bool = False

    def matches(self, host: str, port: int | None) -> bool:
        return host == self.host and (port or 443) == (self.port or 443)

    @classmethod
    def for_server(cls, url: str, *, credentials: bool = False) -> ScopedOrigin:
        """The origin of a server base URL the user gave (``https://host[:port][/base]``)."""
        try:
            parts = urlsplit(url.strip())
            port = parts.port
        except ValueError as exc:
            raise NetworkError(f"invalid server URL: {exc}") from exc
        if parts.scheme != "https" or not parts.hostname:
            raise NetworkError("the server URL must start with https:// and name a host")
        if parts.username is not None or parts.password is not None:
            raise NetworkError("the server URL must not carry credentials")
        if parts.query or parts.fragment:
            raise NetworkError("the server URL must not have a query or fragment")
        base = parts.path.rstrip("/") + "/"
        return cls(parts.hostname, port, (base,), credentials=credentials)


def _path_allowed(path: str, prefixes: Iterable[str]) -> bool:
    if "%" in path or "\\" in path or any(seg in (".", "..") for seg in path.split("/")):
        return False
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in prefixes)


def url_allowed(url: str, scoped: Iterable[ScopedOrigin] = ()) -> bool:
    """True when ``url`` is HTTPS to an allow-listed host (and path, where restricted).

    ``scoped`` origins are matched on host, port and path prefix.
    """
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username:
        return False
    host = parts.hostname or ""
    if any(o.matches(host, parts.port) and _path_allowed(parts.path, o.prefixes) for o in scoped):
        return True
    if parts.port not in (None, 443):
        return False
    if host in ALLOWED_HOSTS:
        return True
    prefixes = ALLOWED_PATH_PREFIXES.get(host)
    return bool(prefixes) and _path_allowed(parts.path, prefixes or ())


REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def redirect_allowed(origin: str, target: str) -> bool:
    """True when a content-addressed download may follow a redirect from ``origin`` to ``target``.

    Registries hand blobs off to storage hosts they choose (a CDN, S3, GCS), so the
    target host is not allow-listed; the caller verifies the digest of what comes back.
    The hop must stay HTTPS without userinfo, on port 443 or the origin's own port, and
    may not point at a link-local, unspecified or multicast IP literal (cloud metadata).
    """
    src, dst = urlsplit(origin), urlsplit(target)
    if dst.scheme != "https" or dst.username or not dst.hostname:
        return False
    if dst.port not in (None, 443, src.port):
        return False
    try:
        ip = ipaddress.ip_address(dst.hostname)
    except ValueError:
        return True
    return not (ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def auth_headers(url: str, env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Optional API credentials from the environment, only for the host they belong to."""
    source = os.environ if env is None else env
    host = urlsplit(url).hostname
    out: dict[str, str] = {}
    for var, bound, header, template in _ENV_AUTH:
        value = source.get(var, "").strip()
        if value and host == bound:
            out[header] = template.format(value)
    return out


def _check_secret_headers(
    url: str, headers: Mapping[str, str] | None, scoped: Iterable[ScopedOrigin] = ()
) -> None:
    parts = urlsplit(url)
    host = parts.hostname or ""
    for name in headers or {}:
        bound = SECRET_HEADER_HOSTS.get(name.lower())
        if bound is None or host in bound:
            continue
        if name.lower() in SCOPED_SECRET_HEADERS and any(
            o.credentials and o.matches(host, parts.port) for o in scoped
        ):
            continue
        raise NetworkError(f"refusing to send credential header to {host}")


def _strip_secret_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    return {k: v for k, v in (headers or {}).items() if k.lower() not in SECRET_HEADER_HOSTS}


MAX_RESPONSE_BYTES = 256 * 1024 * 1024
MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024 * 1024  # streamed bulk files (OSV exports)
CA_BUNDLE_ENV = "STARTUP_SBOM_CA_BUNDLE"
SYSTEM_TRUST_ENV = "STARTUP_SBOM_SYSTEM_TRUST"
_TRUE = frozenset({"1", "true", "yes", "on"})


def default_cache_dir() -> Path:
    return Path(platformdirs.user_cache_dir("startup-sbom", appauthor=False))


@dataclass(frozen=True, slots=True)
class TlsTrust:
    """Which CA certificates verify servers.  Verification itself can never be turned off.

    * neither set: certifi's bundle (or ``SSL_CERT_FILE`` / ``SSL_CERT_DIR``, which httpx
      honours);
    * ``ca_bundle``: exactly the CAs in that PEM file, like ``REQUESTS_CA_BUNDLE``;
    * ``system``: the operating system's trust store through ``truststore``, where
      corporate inspection CAs are usually installed; ``ca_bundle`` is added on top.
    """

    ca_bundle: Path | None = None
    system: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> TlsTrust:
        source = os.environ if env is None else env
        bundle = source.get(CA_BUNDLE_ENV, "").strip()
        system = source.get(SYSTEM_TRUST_ENV, "").strip().lower() in _TRUE
        return cls(Path(bundle) if bundle else None, system)

    def override(self, *, ca_bundle: Path | None = None, system: bool = False) -> TlsTrust:
        """Command-line flags on top of the environment."""
        return TlsTrust(ca_bundle or self.ca_bundle, system or self.system)

    def ssl_context(self) -> ssl.SSLContext | bool:
        """The ``verify`` argument for httpx; raises :class:`NetworkError` on bad input."""
        if self.ca_bundle is None and not self.system:
            return True
        if self.ca_bundle is not None and not self.ca_bundle.is_file():
            raise NetworkError(f"CA bundle {self.ca_bundle} is not a readable file")
        try:
            if self.system:
                try:
                    import truststore
                except ImportError as exc:
                    raise NetworkError(
                        "--system-trust needs the optional extra: "
                        "pip install 'startup-sbom[system-trust]'"
                    ) from exc
                ctx: ssl.SSLContext = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                if self.ca_bundle is not None:
                    ctx.load_verify_locations(cafile=str(self.ca_bundle))
            else:
                ctx = ssl.create_default_context(cafile=str(self.ca_bundle))
        except (ssl.SSLError, OSError) as exc:
            raise NetworkError(f"cannot load CA bundle {self.ca_bundle}: {exc}") from exc
        if ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:  # pragma: no cover
            raise NetworkError("refusing a TLS context without certificate verification")
        return ctx


@dataclass(slots=True)
class Response:
    status: int
    content: bytes
    from_cache: bool = False
    stale: bool = False

    def json(self) -> Any:
        return json.loads(self.content)


class HttpClient:
    """Small synchronous HTTP client shared by all remote sources of a scan."""

    def __init__(
        self,
        *,
        offline: bool = False,
        cache_dir: Path | None = None,
        timeout: float = 30.0,
        retries: int = 3,
        transport: httpx.BaseTransport | None = None,
        trust: TlsTrust | None = None,
    ) -> None:
        self.offline = offline
        self.trust = trust if trust is not None else TlsTrust.from_env()
        self.cache_dir = cache_dir if cache_dir is not None else default_cache_dir()
        self.retries = retries
        self._client: httpx.Client | None = None
        self._timeout = httpx.Timeout(timeout, connect=min(timeout, 10.0))
        self._transport = transport
        self._lock = threading.Lock()
        self.scoped: list[ScopedOrigin] = []

    # -- plumbing -------------------------------------------------------------
    @property
    def client(self) -> httpx.Client:
        with self._lock:
            if self._client is None:
                self._client = httpx.Client(
                    timeout=self._timeout,
                    follow_redirects=False,
                    verify=self.trust.ssl_context(),
                    headers={"User-Agent": f"startup-sbom/{__version__}"},
                    transport=self._transport,
                )
            return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self) -> HttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def allow(self, origin: ScopedOrigin) -> None:
        """Let this client (only) reach ``origin``; see :class:`ScopedOrigin`."""
        if origin not in self.scoped:
            self.scoped.append(origin)

    def _check_url(self, url: str) -> None:
        if not url_allowed(url, self.scoped):
            host = urlsplit(url).hostname
            raise NetworkError(f"refusing request to non-allow-listed URL: {host}")

    def _cache_paths(self, key: str) -> tuple[Path, Path]:
        digest = hashlib.sha256(key.encode()).hexdigest()
        base = self.cache_dir / "http" / digest[:2]
        return base / digest, base / (digest + ".meta.json")

    def cache_meta(self, key: str) -> dict[str, Any] | None:
        """Metadata (``source``, ``fetched``, validators) of a cache entry, if present."""
        _, meta_path = self._cache_paths(key)
        try:
            meta = json.loads(meta_path.read_text("utf-8"))
        except (OSError, ValueError):
            return None
        return meta if isinstance(meta, dict) else None

    def _read_cache(self, key: str) -> tuple[bytes, dict[str, Any]] | None:
        meta = self.cache_meta(key)
        if meta is None:
            return None
        try:
            return self._cache_paths(key)[0].read_bytes(), meta
        except OSError:
            return None

    def _write_cache(self, key: str, body: bytes | None, headers: Mapping[str, str]) -> None:
        """Store ``body`` (``None``: the body file is already in place) and its metadata."""
        body_path, meta_path = self._cache_paths(key)
        meta = {
            "source": cache_source(key),
            "fetched": time.time(),
            "etag": headers.get("etag"),
            "last_modified": headers.get("last-modified"),
        }
        try:
            body_path.parent.mkdir(parents=True, exist_ok=True)
            if body is not None:
                _atomic_write(body_path, body)
            _atomic_write(meta_path, json.dumps(meta).encode())
        except OSError as exc:
            log.debug("cache write failed: %s", exc)

    def _touch_cache(self, key: str, meta: dict[str, Any]) -> None:
        _, meta_path = self._cache_paths(key)
        meta["fetched"] = time.time()
        try:
            _atomic_write(meta_path, json.dumps(meta).encode())
        except OSError as exc:
            log.debug("cache touch failed: %s", exc)

    # -- requests -------------------------------------------------------------
    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        params: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
        stream: bool = False,
        redirects: int = 0,
    ) -> httpx.Response:
        """Send one request (retrying 429/5xx) and return the raw response.

        With ``stream=True`` the body is left unread and the caller must close the
        response.  ``redirects`` > 0 follows up to that many hops allowed by
        :func:`redirect_allowed`; only callers that verify a digest of the body may
        ask for that.  Credential headers are dropped when a hop changes host.
        """
        self._check_url(url)
        first = url
        for _hop in range(redirects + 1):
            resp = self._attempt(
                method,
                url,
                headers=headers,
                json_body=json_body,
                params=params,
                data=data,
                stream=stream,
            )
            location = resp.headers.get("location")
            if not redirects or resp.status_code not in REDIRECT_STATUSES or not location:
                return resp
            resp.close()
            target = urljoin(url, location)
            if not redirect_allowed(first, target):
                dest = urlsplit(target).hostname
                raise NetworkError(f"refusing redirect from {urlsplit(url).hostname} to {dest}")
            if urlsplit(target).netloc != urlsplit(url).netloc:
                headers = _strip_secret_headers(headers)
            url, params = target, None
        raise NetworkError(f"too many redirects from {urlsplit(first).hostname}")

    def _attempt(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None,
        json_body: Any,
        params: Mapping[str, str] | None,
        data: Mapping[str, str] | None,
        stream: bool,
    ) -> httpx.Response:
        _check_secret_headers(url, headers, self.scoped)
        if self.offline:
            raise NetworkError("offline mode: network access disabled")
        delay = 1.0
        last_exc: Exception | None = None
        where = _where(url)
        for attempt in range(self.retries + 1):
            started = time.monotonic()
            try:
                request = self.client.build_request(
                    method, url, headers=headers, json=json_body, params=params, data=data
                )
                resp = self.client.send(request, stream=True)
                if not stream:
                    resp = self._receive(resp, None)  # size-capped while reading
            except httpx.HTTPError as exc:
                last_exc = exc
                ops.info("%s %s failed: %s", method, where, type(exc).__name__)
            else:
                length = resp.headers.get("content-length", "")
                if not stream:
                    size = _size(len(resp.content))
                else:
                    size = _size(int(length)) if length.isdigit() else "streamed"
                ops.info(
                    "%s %s → %d (%.0f ms, %s)",
                    method,
                    where,
                    resp.status_code,
                    (time.monotonic() - started) * 1000,
                    size,
                )
                if resp.status_code not in (429, 500, 502, 503, 504):
                    return resp
                resp.close()
                last_exc = NetworkError(f"HTTP {resp.status_code}")
                retry_after = resp.headers.get("retry-after", "")
                if retry_after.isdigit():
                    delay = min(float(retry_after), 60.0)
            if attempt < self.retries:
                time.sleep(delay)
                delay = min(delay * 2, 30.0)
        host = urlsplit(url).hostname
        raise NetworkError(f"request to {host} failed: {last_exc}")

    @staticmethod
    def _receive(resp: httpx.Response, dest: Path | None) -> httpx.Response:
        """Read a streamed response under the size caps; never buffers more than allowed.

        With ``dest`` a 200 body goes to that file (the returned response is then empty).
        """
        host = resp.request.url.host
        limit = MAX_DOWNLOAD_BYTES if dest is not None else MAX_RESPONSE_BYTES
        received = 0
        chunks: list[bytes] = []
        try:
            out = dest.open("wb") if dest is not None and resp.status_code == 200 else None
            try:
                for chunk in resp.iter_bytes():
                    received += len(chunk)
                    if received > limit:
                        raise NetworkError(f"response from {host} too large")
                    if out is not None:
                        out.write(chunk)
                    else:
                        chunks.append(chunk)
            finally:
                if out is not None:
                    out.close()
        finally:
            resp.close()
        resp_headers = httpx.Headers(resp.headers)
        for name in ("content-encoding", "content-length", "transfer-encoding"):
            resp_headers.pop(name, None)  # the body below is already decoded
        return httpx.Response(
            resp.status_code,
            headers=resp_headers,
            content=b"".join(chunks),
            request=resp.request,
        )

    def get(
        self,
        url: str,
        *,
        ttl: float | None = None,
        params: Mapping[str, str] | None = None,
        headers: dict[str, str] | None = None,
        cache_key: str | None = None,
    ) -> Response:
        """GET with optional caching.  ``ttl`` (seconds) enables the cache."""
        key = cache_key or url + ("?" + json.dumps(dict(params), sort_keys=True) if params else "")
        cached = self._read_cache(key) if ttl is not None else None
        if cached is not None:
            body, meta = cached
            age = time.time() - float(meta.get("fetched", 0))
            if age <= (ttl or 0) or self.offline:
                ops.info("cache hit %s (age %s)", _where(url), _age(age))
                return Response(200, body, from_cache=True, stale=age > (ttl or 0))
        if self.offline:
            raise NetworkError(f"offline mode and no cached copy of {urlsplit(url).hostname}")
        req_headers = dict(headers or {})
        if cached is not None:
            _, meta = cached
            if meta.get("etag"):
                req_headers["If-None-Match"] = str(meta["etag"])
            if meta.get("last_modified"):
                req_headers["If-Modified-Since"] = str(meta["last_modified"])
        try:
            resp = self.send("GET", url, headers=req_headers, params=params)
        except NetworkError:
            if cached is not None:
                log.warning("using stale cache for %s", urlsplit(url).hostname)
                return Response(200, cached[0], from_cache=True, stale=True)
            raise
        if resp.status_code == 304 and cached is not None:
            self._touch_cache(key, cached[1])
            return Response(200, cached[0], from_cache=True)
        if not 200 <= resp.status_code < 300:
            raise NetworkError(
                f"HTTP {resp.status_code} from {urlsplit(url).hostname}", status=resp.status_code
            )
        if ttl is not None:
            self._write_cache(key, resp.content, resp.headers)
        return Response(resp.status_code, resp.content)

    def download(self, url: str, *, ttl: float, cache_key: str | None = None) -> tuple[Path, bool]:
        """Stream a large file into the cache and return ``(path, stale)``.

        The copy is revalidated (ETag / Last-Modified) once older than ``ttl``.  Offline,
        or when the refresh fails, an existing copy is returned as stale.
        """
        key = cache_key or url
        body_path, _ = self._cache_paths(key)
        meta = self.cache_meta(key)
        have = meta is not None and body_path.is_file()
        age = time.time() - float(meta.get("fetched", 0)) if meta is not None else float("inf")
        if have and (age <= ttl or self.offline):
            ops.info("cache hit %s (age %s)", _where(url), _age(age))
            return body_path, age > ttl
        if self.offline:
            raise NetworkError(f"offline mode and no cached copy of {urlsplit(url).hostname}")
        headers: dict[str, str] = {}
        if have and meta is not None:
            if meta.get("etag"):
                headers["If-None-Match"] = str(meta["etag"])
            if meta.get("last_modified"):
                headers["If-Modified-Since"] = str(meta["last_modified"])
        body_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=body_path.parent, prefix=".tmp-")
        os.close(fd)
        partial = Path(tmp)
        try:
            resp = self._receive(self.send("GET", url, headers=headers, stream=True), partial)
            if resp.status_code == 304 and have and meta is not None:
                self._touch_cache(key, meta)
                return body_path, False
            if resp.status_code != 200:
                raise NetworkError(f"HTTP {resp.status_code} from {urlsplit(url).hostname}")
            partial.replace(body_path)
            self._write_cache(key, None, resp.headers)
            return body_path, False
        except NetworkError:
            if have:
                log.warning("using stale cache for %s", urlsplit(url).hostname)
                return body_path, True
            raise
        finally:
            partial.unlink(missing_ok=True)

    def post_json(self, url: str, body: Any, *, headers: dict[str, str] | None = None) -> Response:
        """POST a JSON body (never cached)."""
        return self.send_json("POST", url, body, headers=headers)

    def send_json(
        self, method: str, url: str, body: Any, *, headers: dict[str, str] | None = None
    ) -> Response:
        """Send a JSON body with ``method`` (POST, PUT, ...); never cached."""
        resp = self.send(method, url, json_body=body, headers=headers)
        if not 200 <= resp.status_code < 300:
            raise NetworkError(
                f"HTTP {resp.status_code} from {urlsplit(url).hostname}", status=resp.status_code
            )
        return Response(resp.status_code, resp.content)

    # -- generic json cache for derived data ----------------------------------
    def cache_get_json(self, namespace: str, key: str, ttl: float) -> Any | None:
        cached = self._read_cache(f"{namespace}:{key}")
        if cached is None:
            return None
        body, meta = cached
        age = time.time() - float(meta.get("fetched", 0))
        if age > ttl and not self.offline:
            return None
        try:
            return json.loads(body)
        except ValueError:
            return None

    def cache_put_json(self, namespace: str, key: str, value: Any) -> None:
        self._write_cache(f"{namespace}:{key}", json.dumps(value).encode(), {})


def cache_source(key: str) -> str:
    """What a cache entry came from: the host of a URL key, else the key's namespace."""
    if key.startswith("https://"):
        return urlsplit(key).hostname or "?"
    return key.split(":", 1)[0]


def _where(url: str) -> str:
    """``host/path`` of ``url`` for the operation log (never the query string)."""
    parts = urlsplit(url)
    path = parts.path if len(parts.path) <= 80 else parts.path[:79] + "…"
    return f"{parts.hostname or '?'}{path}"


def _size(n: int) -> str:
    return f"{n / 1024:.1f} kB" if n >= 1024 else f"{n} B"


def _age(seconds: float) -> str:
    if seconds < 120:
        return f"{seconds:.0f}s"
    if seconds < 7200:
        return f"{seconds / 60:.0f}m"
    return f"{seconds / 3600:.1f}h"


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        Path(tmp).replace(path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
