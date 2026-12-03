"""Hardened HTTP access for remote data sources.

* HTTPS only, to an explicit host allow-list; TLS verification is never disabled.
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

ALLOWED_HOSTS = frozenset(
    {
        "api.osv.dev",
        "osv-vulnerabilities.storage.googleapis.com",
        "api.first.org",
        "epss.empiricalsecurity.com",
        "www.cisa.gov",
        "security.archlinux.org",
        "services.nvd.nist.gov",
        "endoflife.date",
        # structured intel feeds (startup_sbom.intel)
        "cveawg.mitre.org",
        "ubuntu.com",
        "access.redhat.com",
        "api.github.com",
    }
)

# General-purpose hosts are allowed only below fixed path prefixes, so the allow-list
# keeps meaning something (anyone can publish under raw.githubusercontent.com).
ALLOWED_PATH_PREFIXES: Mapping[str, tuple[str, ...]] = {
    "raw.githubusercontent.com": (
        "/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
        "/projectdiscovery/nuclei-templates/main/cves.json",
        "/nomi-sec/PoC-in-GitHub/master/",
    ),
    "gitlab.com": ("/exploit-database/exploitdb/-/raw/main/files_exploits.csv",),
    # vendor CSAF VEX feeds (startup_sbom.vulns.vex.feeds)
    "security.access.redhat.com": ("/data/csaf/v2/vex/",),
    "ftp.suse.com": ("/pub/projects/security/csaf-vex/",),
}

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


def default_cache_dir() -> Path:
    return Path(platformdirs.user_cache_dir("startup-sbom", appauthor=False))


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
    ) -> None:
        self.offline = offline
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
                    verify=True,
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

    def _read_cache(self, key: str) -> tuple[bytes, dict[str, Any]] | None:
        body_path, meta_path = self._cache_paths(key)
        try:
            meta = json.loads(meta_path.read_text("utf-8"))
            return body_path.read_bytes(), meta
        except (OSError, ValueError):
            return None

    def _write_cache(self, key: str, body: bytes, headers: Mapping[str, str]) -> None:
        body_path, meta_path = self._cache_paths(key)
        meta = {
            "fetched": time.time(),
            "etag": headers.get("etag"),
            "last_modified": headers.get("last-modified"),
        }
        try:
            body_path.parent.mkdir(parents=True, exist_ok=True)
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
                resp = self.client.send(request, stream=stream)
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
                    if not stream and len(resp.content) > MAX_RESPONSE_BYTES:
                        raise NetworkError(f"response from {urlsplit(url).hostname} too large")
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
