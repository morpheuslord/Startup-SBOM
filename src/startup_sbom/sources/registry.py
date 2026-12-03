"""``registry:<ref>``: pull an image over the OCI distribution API, no engine needed.

The tag's manifest or index is fetched, the manifest for ``--platform`` is chosen
by the same code that reads ``oci-archive:`` layouts, and the config and layers are
downloaded by digest.  Every document and blob is checked against its digest and
descriptor size while it streams into the size-capped scan :class:`Workspace`;
layers are then decompressed once and read through the tar VFS.  Nothing from the
image is executed or extracted.

Network scope: a private :class:`HttpClient` that may reach ``/v2/`` on the
registry named in the target, the exact token endpoint that registry advertises,
and the storage hosts a digest-addressed download is redirected to.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from startup_sbom.errors import NetworkError, TargetError
from startup_sbom.net import HttpClient, ScopedOrigin, TlsTrust, redirect_allowed
from startup_sbom.rootfs import LayerBlob
from startup_sbom.sources.archive import DEFAULT_MAX_ENTRIES, Opened, image_opened
from startup_sbom.sources.compression import CHUNK, Workspace
from startup_sbom.sources.credentials import DOCKER_HUB, Credentials, CredentialStore
from startup_sbom.sources.oci import (
    INDEX_TYPES,
    MANIFEST_TYPES,
    MAX_JSON,
    MT_DOCKER_LIST,
    MT_DOCKER_MANIFEST,
    MT_OCI_INDEX,
    MT_OCI_MANIFEST,
    Platform,
    load_oci,
    parse_json,
)
from startup_sbom.sources.validate import (
    BLOB_DIGEST_RE,
    IMAGE_REF_RE,
    MAX_NAME_LEN,
    MAX_REF_LEN,
    clean,
)

REGISTRY = "registry"
DOCKER_HUB_API = "registry-1.docker.io"
DOCKER_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io"})
HTTP_TIMEOUT = 60.0
MAX_REDIRECTS = 5
MAX_TOKEN_BYTES = 1024 * 1024
MAX_TOKEN_LEN = 16 * 1024
ACCEPT = ", ".join((MT_OCI_INDEX, MT_OCI_MANIFEST, MT_DOCKER_LIST, MT_DOCKER_MANIFEST))
_CHALLENGE_PARAM = re.compile(r'([A-Za-z_]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))')


@dataclass(frozen=True, slots=True)
class ImageReference:
    """A parsed ``[registry/]repository[:tag][@digest]`` with Docker Hub defaults applied."""

    registry: str  # host[:port] as written; "docker.io" for Docker Hub
    repository: str
    tag: str | None = None
    digest: str | None = None

    @classmethod
    def parse(cls, text: str) -> ImageReference:
        """Validate ``text`` against the distribution reference grammar."""
        if not text or len(text) > MAX_REF_LEN or text.startswith("-"):
            raise TargetError(f"registry: invalid image reference {clean(text, 200)!r}")
        m = IMAGE_REF_RE.match(text)
        if not m or len(m.group("name")) > MAX_NAME_LEN:
            raise TargetError(
                f"registry: invalid image reference {clean(text, 200)!r} (expected e.g. "
                "alpine:3.20, ghcr.io/org/app:1.0 or registry.example.com:5000/app@sha256:...)"
            )
        name, tag, digest = m.group("name"), m.group("tag"), m.group("digest")
        first, sep, rest = name.partition("/")
        if sep and ("." in first or ":" in first or first == "localhost" or first[0] == "["):
            registry, repository = first.lower(), rest
        else:
            registry, repository = DOCKER_HUB, name
        if repository != repository.lower():
            raise TargetError(f"registry: repository names must be lowercase: {clean(text, 200)!r}")
        if registry in DOCKER_HUB_ALIASES:
            registry = DOCKER_HUB
            if "/" not in repository:
                repository = f"library/{repository}"
        if digest is not None and not BLOB_DIGEST_RE.match(digest):
            raise TargetError(f"registry: unsupported digest {clean(digest, 200)!r}")
        if tag is None and digest is None:
            tag = "latest"
        return cls(registry, repository, tag, digest)

    @property
    def base_url(self) -> str:
        """``https://host[:port]`` of the registry API."""
        return f"https://{DOCKER_HUB_API if self.registry == DOCKER_HUB else self.registry}"

    @property
    def reference(self) -> str:
        """The manifest reference to fetch: the digest if pinned, else the tag."""
        return self.digest or self.tag or "latest"

    def __str__(self) -> str:
        out = f"{self.registry}/{self.repository}"
        if self.tag:
            out += f":{self.tag}"
        if self.digest:
            out += f"@{self.digest}"
        return out


@dataclass(frozen=True, slots=True)
class Challenge:
    """A parsed ``WWW-Authenticate`` header (``Bearer realm=...,service=...``)."""

    scheme: str
    params: dict[str, str] = field(default_factory=dict)

    @classmethod
    def parse(cls, header: str) -> Challenge:
        scheme, _, rest = header.strip().partition(" ")
        params = {
            k.lower(): (quoted.replace('\\"', '"') if quoted else bare)
            for k, quoted, bare in _CHALLENGE_PARAM.findall(rest[:8192])
        }
        return cls(scheme.lower(), params)


@dataclass(frozen=True, slots=True)
class Fetched:
    """A verified download: where it landed and what it was."""

    blob: LayerBlob
    digest: str
    media_type: str | None
    advertised_digest: str | None


def _same_site(realm_host: str, registry_host: str) -> bool:
    """Whether the registry's credentials may go to its token endpoint.

    True for the same host, or a host under the registry's parent domain
    (``auth.docker.io`` for ``registry-1.docker.io``, ``gitlab.com`` for
    ``registry.gitlab.com``).  IP literals only match themselves.
    """
    if realm_host == registry_host:
        return True
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(registry_host)
        return False
    labels = registry_host.split(".")
    if len(labels) < 3:
        return False
    parent = ".".join(labels[1:])
    return realm_host == parent or realm_host.endswith("." + parent)


class RegistryClient:
    """Talks the distribution API to one registry, pull-only, with a narrow network scope."""

    def __init__(
        self,
        ref: ImageReference,
        http: HttpClient,
        ws: Workspace,
        credentials: CredentialStore | None = None,
    ) -> None:
        self.ref = ref
        self.http = http
        self.ws = ws
        self.warnings: list[str] = []
        self._store = credentials
        self._creds: Credentials | None = None
        self._creds_loaded = False
        self._auth: dict[str, str] = {}
        api = urlsplit(ref.base_url)
        self.host = api.hostname or ""
        http.allow(ScopedOrigin(self.host, api.port, ("/v2/",), credentials=True))

    # -- auth -----------------------------------------------------------------
    def _credentials(self) -> Credentials | None:
        if not self._creds_loaded:
            self._creds_loaded = True
            store = self._store if self._store is not None else CredentialStore()
            self._creds = store.lookup(self.ref.registry)
            self.warnings.extend(store.warnings)
        return self._creds

    def _authenticate(self, header: str) -> None:
        challenge = Challenge.parse(header)
        creds = self._credentials()
        if challenge.scheme == "basic":
            if creds is None or creds.identity:
                raise self._denied(401)
            self._auth = {"Authorization": creds.basic()}
        elif challenge.scheme == "bearer":
            self._auth = {"Authorization": f"Bearer {self._token(challenge, creds)}"}
        else:
            raise TargetError(
                f"registry {self.ref.registry}: unsupported auth scheme "
                f"{clean(challenge.scheme, 32)!r}"
            )

    def _token(self, challenge: Challenge, creds: Credentials | None) -> str:
        realm = challenge.params.get("realm", "")
        if not redirect_allowed(self.ref.base_url, realm):
            raise TargetError(
                f"registry {self.ref.registry}: refusing token endpoint {clean(realm, 200)!r}"
            )
        parts = urlsplit(realm)
        realm_host = parts.hostname or ""
        send_creds = creds is not None and _same_site(realm_host, self.host)
        if creds is not None and not send_creds:
            self.warnings.append(
                f"not sending {self.ref.registry} credentials to token host {realm_host}"
            )
        self.http.allow(
            ScopedOrigin(realm_host, parts.port, (parts.path or "/",), credentials=send_creds)
        )
        query = {"scope": f"repository:{self.ref.repository}:pull"}
        if challenge.params.get("service"):
            query["service"] = challenge.params["service"]
        try:
            if send_creds and creds is not None and creds.identity:
                form = {
                    **query,
                    "grant_type": "refresh_token",
                    "refresh_token": creds.secret,
                    "client_id": "startup-sbom",
                }
                resp = self.http.send("POST", realm, data=form, stream=True)
            else:
                auth = {"Authorization": creds.basic()} if send_creds and creds else None
                resp = self.http.send("GET", realm, params=query, headers=auth, stream=True)
            with contextlib.closing(resp):
                if resp.status_code in (401, 403):
                    raise self._denied(resp.status_code, token=True)
                if resp.status_code != 200:
                    raise TargetError(
                        f"registry {self.ref.registry}: token endpoint {realm_host} "
                        f"returned HTTP {resp.status_code}"
                    )
                body = bytearray()
                self._drain(resp, MAX_TOKEN_BYTES, body.extend, "token response")
        except NetworkError as exc:
            raise TargetError(f"registry {self.ref.registry}: {exc}") from exc
        try:
            doc = json.loads(bytes(body))
        except (ValueError, RecursionError) as exc:
            raise TargetError(f"registry {self.ref.registry}: invalid token response") from exc
        token = doc.get("token") or doc.get("access_token") if isinstance(doc, dict) else None
        if (
            not isinstance(token, str)
            or not token
            or len(token) > MAX_TOKEN_LEN
            or any(ord(c) < 0x21 or ord(c) > 0x7E for c in token)
        ):
            raise TargetError(f"registry {self.ref.registry}: token response has no usable token")
        return token

    def _denied(self, status: int, *, token: bool = False) -> TargetError:
        creds = self._creds
        if creds is not None:
            how = f"the credentials from {creds.source} were rejected"
        else:
            how = "no credentials found (run `docker login` or configure a credential helper)"
        where = "token endpoint" if token else "registry"
        return TargetError(
            f"registry {self.ref.registry}: {where} denied access to "
            f"{self.ref.repository} (HTTP {status}): {how}"
        )

    # -- transfer -------------------------------------------------------------
    @contextlib.contextmanager
    def _open(self, kind: str, ref: str, *, redirects: int) -> Iterator[httpx.Response]:
        url = f"{self.ref.base_url}/v2/{self.ref.repository}/{kind}/{ref}"
        headers = {"Accept": ACCEPT} if kind == "manifests" else {}
        try:
            for attempt in range(2):
                resp = self.http.send(
                    "GET", url, headers={**headers, **self._auth}, stream=True, redirects=redirects
                )
                if resp.status_code != 401 or attempt == 1:
                    break
                challenge = resp.headers.get("www-authenticate", "")
                resp.close()
                if not challenge:
                    raise self._denied(401)
                self._authenticate(challenge)
            with contextlib.closing(resp):
                if resp.status_code in (401, 403):
                    raise self._denied(resp.status_code)
                if resp.status_code == 404:
                    what = "manifest" if kind == "manifests" else "blob"
                    raise TargetError(
                        f"registry {self.ref.registry}: {what} {clean(ref, 160)} not found in "
                        f"{self.ref.repository} (HTTP 404)"
                    )
                if resp.status_code != 200:
                    raise TargetError(
                        f"registry {self.ref.registry}: unexpected HTTP {resp.status_code} "
                        f"for {kind}/{clean(ref, 160)}"
                    )
                yield resp
        except NetworkError as exc:
            raise TargetError(f"registry {self.ref.registry}: {exc}") from exc

    def _drain(
        self, resp: httpx.Response, cap: int, sink: Callable[[bytes], object], what: str
    ) -> int:
        length = resp.headers.get("content-length", "")
        if length.isdigit() and int(length) > cap:
            raise TargetError(f"{what} is {length} bytes, over the limit of {cap}")
        total = 0
        try:
            for chunk in resp.iter_bytes(CHUNK):
                total += len(chunk)
                if total > cap:
                    raise TargetError(f"{what} exceeds the limit of {cap} bytes")
                sink(chunk)
        except httpx.HTTPError as exc:
            raise TargetError(f"download of {what} failed: {type(exc).__name__}") from exc
        return total

    def download(
        self, kind: str, ref: str, *, cap: int, size: int | None = None, digest: str | None = None
    ) -> Fetched:
        """Stream ``/v2/<repo>/<kind>/<ref>`` into the workspace, verifying size and digest."""
        alg = digest.split(":", 1)[0] if digest else "sha256"
        hasher = hashlib.new(alg)
        what = f"{kind[:-1]} {clean(ref, 100)}"
        if size is not None:
            if size < 0 or size > cap:
                raise TargetError(f"{what} is {size} bytes, over the limit of {cap}")
            cap = size
        path = self.ws.new_file(".blob")
        # tags may not move to another host; digest-addressed content may
        redirects = MAX_REDIRECTS if digest else 0

        def write(chunk: bytes) -> None:
            self.ws.charge(len(chunk), what)
            hasher.update(chunk)
            out.write(chunk)

        with self._open(kind, ref, redirects=redirects) as resp, open(path, "wb") as out:
            total = self._drain(resp, cap, write, what)
            media = resp.headers.get("content-type", "").split(";", 1)[0].strip() or None
            advertised = resp.headers.get("docker-content-digest")
        if size is not None and total != size:
            raise TargetError(f"{what}: got {total} bytes, the descriptor says {size}")
        actual = f"{alg}:{hasher.hexdigest()}"
        if digest is not None and actual != digest:
            raise TargetError(f"{what}: digest mismatch (got {actual})")
        # a registry may label the content with its own digest; it must agree with ours
        if (
            advertised
            and BLOB_DIGEST_RE.match(advertised)
            and advertised.startswith(alg + ":")
            and advertised != actual
        ):
            raise TargetError(f"{what}: content does not match Docker-Content-Digest")
        return Fetched(LayerBlob(path, 0, total, label=what), actual, media, advertised)


class RegistryStore:
    """A registry repository seen as an OCI layout, for :func:`load_oci`.

    ``index.json`` is the target's tag (a single manifest is wrapped in a one-entry
    index); ``blobs/<alg>/<hex>`` are fetched on demand.  Descriptors read from each
    document tell the store whether a digest is a manifest, a config or a layer and
    how big it must be.
    """

    def __init__(self, client: RegistryClient, ws: Workspace) -> None:
        self.client = client
        self.ws = ws
        self._blobs: dict[str, LayerBlob] = {}
        self._sizes: dict[str, int] = {}
        self._manifests: set[str] = set()
        self._configs: set[str] = set()
        self._layers: set[str] = set()

    @staticmethod
    def _digest(name: str) -> str | None:
        parts = name.split("/")
        if len(parts) != 3 or parts[0] != "blobs":
            return None
        digest = f"{parts[1]}:{parts[2]}"
        return digest if BLOB_DIGEST_RE.match(digest) else None

    def has(self, name: str) -> bool:
        return name == "index.json" or self._digest(name) is not None

    def blob(self, name: str) -> LayerBlob:
        if name == "index.json":
            return self._root()
        digest = self._digest(name)
        if digest is None:
            raise TargetError(f"invalid blob name {clean(name, 200)!r}")
        cached = self._blobs.get(digest)
        if cached is not None:
            return cached
        size = self._sizes.get(digest)
        if digest in self._manifests:
            got = self.client.download("manifests", digest, cap=MAX_JSON, size=size, digest=digest)
            self._learn(got.blob)
            blob = got.blob
        elif digest in self._configs:
            blob = self.client.download(
                "blobs", digest, cap=MAX_JSON, size=size, digest=digest
            ).blob
        else:
            room = max(0, self.ws.max_bytes - self.ws.used)
            raw = self.client.download("blobs", digest, cap=room, size=size, digest=digest).blob
            blob = self.ws.materialize(raw, key=digest)
            if blob.path != raw.path:
                with contextlib.suppress(OSError):
                    os.unlink(raw.path)  # verified and decompressed; keep only the tar
        self._blobs[digest] = blob
        return blob

    def _root(self) -> LayerBlob:
        ref = self.client.ref
        got = self.client.download("manifests", ref.reference, cap=MAX_JSON, digest=ref.digest)
        with got.blob.open() as f:
            doc = parse_json(f.read(), "registry manifest")
        if not isinstance(doc, dict):
            raise TargetError("registry manifest is not a JSON object")
        if doc.get("schemaVersion") == 1:
            raise TargetError("Docker schema 1 manifests are not supported; re-push the image")
        media = doc.get("mediaType") or got.media_type
        self._learn_doc(doc)
        if media in INDEX_TYPES or ("manifests" in doc and "layers" not in doc):
            return got.blob
        if media not in MANIFEST_TYPES and "layers" not in doc:
            raise TargetError(f"unsupported manifest media type {clean(media, 100)!r}")
        self._blobs[got.digest] = got.blob
        index = {
            "schemaVersion": 2,
            "mediaType": MT_OCI_INDEX,
            "manifests": [
                {
                    "mediaType": media if media in MANIFEST_TYPES else MT_OCI_MANIFEST,
                    "digest": got.digest,
                    "size": got.blob.size,
                }
            ],
        }
        raw = json.dumps(index).encode()
        path = self.ws.new_file(".json")
        with open(path, "wb") as f:
            f.write(raw)
        return LayerBlob(path, 0, len(raw), label="index.json")

    def _learn(self, blob: LayerBlob) -> None:
        with blob.open() as f:
            raw = f.read(MAX_JSON + 1)
        with contextlib.suppress(TargetError):
            self._learn_doc(parse_json(raw, "manifest"))

    def _learn_doc(self, doc: object) -> None:
        """Remember what the descriptors in ``doc`` say about the digests they name."""
        if not isinstance(doc, dict):
            return
        groups: list[tuple[set[str], Any]] = [
            (self._manifests, doc.get("manifests")),
            (self._configs, [doc.get("config")]),
            (self._layers, doc.get("layers")),
        ]
        for bucket, descs in groups:
            if not isinstance(descs, list):
                continue
            for desc in descs[:1000]:
                if not isinstance(desc, dict):
                    continue
                digest = desc.get("digest")
                if not isinstance(digest, str) or not BLOB_DIGEST_RE.match(digest):
                    continue
                bucket.add(digest)
                size = desc.get("size")
                if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
                    self._sizes.setdefault(digest, size)


def open_registry(
    text: str,
    ws: Workspace,
    *,
    reference: str,
    platform: Platform | None = None,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    http: HttpClient | None = None,
    credentials: CredentialStore | None = None,
    tls: TlsTrust | None = None,
) -> Opened:
    """Pull ``text`` (an image reference) into ``ws`` and open it as a read-only RootFS."""
    ref = ImageReference.parse(text)
    client_http = http or HttpClient(timeout=HTTP_TIMEOUT, trust=tls)
    try:
        client = RegistryClient(ref, client_http, ws, credentials)
        store = RegistryStore(client, ws)
        src = load_oci(store, ws, REGISTRY, platform=platform)
    finally:
        if http is None:
            client_http.close()
    src.repo_tags = [str(ref)]
    src.warnings.extend(client.warnings)
    return image_opened(src, ws, reference, max_entries, engine=REGISTRY)
