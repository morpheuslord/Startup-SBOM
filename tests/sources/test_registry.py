"""registry: targets against an in-process HTTPS registry (real TLS, no engine)."""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
from collections import deque
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import imgbuild
import pytest

pytest.importorskip("cryptography")

from fakeregistry import MT_INDEX, MT_MANIFEST, FakeRegistry, RegistryServer, make_ca

from startup_sbom.errors import TargetError
from startup_sbom.net import HttpClient
from startup_sbom.sources import open_target, parse_target
from startup_sbom.sources import registry as regmod
from startup_sbom.sources.compression import Workspace
from startup_sbom.sources.credentials import CredentialStore
from startup_sbom.sources.oci import Platform
from startup_sbom.sources.registry import (
    Challenge,
    ImageReference,
    _same_site,
    open_registry,
)

# --------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def tls(tmp_path_factory: pytest.TempPathFactory) -> tuple[Any, Any]:
    return make_ca(tmp_path_factory.mktemp("ca"))


@pytest.fixture
def reg(tls: tuple[Any, Any]) -> Iterator[FakeRegistry]:
    registry = FakeRegistry()
    server = RegistryServer(registry, tls[0])
    try:
        yield registry
    finally:
        server.close()


@pytest.fixture
def http(tls: tuple[Any, Any]) -> Iterator[HttpClient]:
    client = HttpClient(transport=httpx.HTTPTransport(verify=tls[1]), retries=2, timeout=10)
    try:
        yield client
    finally:
        client.close()


@pytest.fixture
def nocreds(tmp_path: Path) -> CredentialStore:
    """An empty Docker config, so the developer's own ~/.docker never leaks into tests."""
    d = tmp_path / "docker-empty"
    d.mkdir()
    return CredentialStore(d)


def creds_with(tmp_path: Path, config: dict[str, Any]) -> CredentialStore:
    d = tmp_path / "docker"
    d.mkdir(exist_ok=True)
    (d / "config.json").write_text(json.dumps(config))
    return CredentialStore(d)


def publish(
    reg: FakeRegistry,
    platforms: list[tuple[str, str | None, list[bytes]]] | None = None,
    *,
    tag: str = "1.0",
    single: bool = False,
    compression: str | None = "gzip",
) -> str:
    """Push an image built by imgbuild; ``single`` tags the manifest instead of an index."""
    files = imgbuild.oci_files(
        platforms or [("amd64", None, imgbuild.default_layers())],
        compression=compression,
        nested=not single,
        attestation=not single,
    )
    top = reg.load_layout(files, tag)
    if single:
        index = json.loads(files["index.json"])
        digest = index["manifests"][0]["digest"]
        reg.tags[tag] = digest
        return str(digest)
    return top


def pull(
    reg: FakeRegistry,
    http: HttpClient,
    creds: CredentialStore,
    *,
    tag: str = "1.0",
    platform: str | None = None,
    max_bytes: int = 1 << 30,
    ref: str | None = None,
) -> Any:
    ws = Workspace(max_bytes=max_bytes)
    ref = ref or reg.ref(tag)
    try:
        opened = open_registry(
            ref,
            ws,
            reference=f"registry:{ref}",
            platform=Platform.parse(platform) if platform else None,
            http=http,
            credentials=creds,
        )
    except BaseException:
        ws.close()
        raise
    return opened


def _assert_image(fs: Any) -> None:
    assert not fs.exists("/etc/shadow")  # whiteout in layer 2
    assert fs.read_text("/srv/data/new.txt") == "new"
    assert "app:x:1000" in fs.read_text("/etc/passwd")
    assert fs.stat("/bin/sudo").is_setuid


# --------------------------------------------------------------------------- happy paths
@pytest.mark.parametrize("compression", [None, "gzip", "zstd"])
def test_pull_single_manifest(
    reg: FakeRegistry,
    http: HttpClient,
    nocreds: CredentialStore,
    scratch: Path,
    compression: str | None,
) -> None:
    digest = publish(reg, single=True, compression=compression)
    opened = pull(reg, http, nocreds)
    try:
        _assert_image(opened.fs)
        assert opened.target.kind == "registry"
        assert opened.target.digest == digest
        assert opened.target.platform == "linux/amd64"
        assert opened.container.engine == "registry"
        assert opened.container.image == reg.ref()
        assert opened.container.image_digest == digest
        assert "DB_PASSWORD" in opened.container.redacted_env_keys
        # a compressed layer is kept only as its decompressed tar, never both
        files = os.listdir(os.path.dirname(opened.fs.layers[0].path))
        blobs = [f for f in files if f.endswith(".blob")]  # manifest + config (+ raw layers)
        assert len(blobs) == 2 + (3 if compression is None else 0)
    finally:
        opened.fs.close()
    assert imgbuild.leftovers(scratch) == []
    # no credentials were ever offered on an open registry
    assert all("authorization" not in r[2] for r in reg.requests)
    assert all(r[0] == "GET" for r in reg.requests)


def test_open_target_end_to_end(
    reg: FakeRegistry,
    tls: tuple[Any, Any],
    tmp_path: Path,
    scratch: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    publish(reg, single=True)
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))

    def client(**kw: Any) -> HttpClient:
        return HttpClient(transport=httpx.HTTPTransport(verify=tls[1]), **kw)

    monkeypatch.setattr(regmod, "HttpClient", client)
    with open_target(f"registry:{reg.ref()}") as acq:
        _assert_image(acq.fs)
        assert acq.target.reference == f"registry:{reg.ref()}"
    assert imgbuild.leftovers(scratch) == []
    with pytest.raises(TargetError, match="offline"):
        open_target(f"registry:{reg.ref()}", offline=True)


def test_result_cache_keys_registry_images_by_manifest_digest(
    reg: FakeRegistry,
    tls: tuple[Any, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from startup_sbom.context import ScanOptions
    from startup_sbom.pipeline import scan
    from startup_sbom.resultcache import ResultCache

    publish(reg, single=True)
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path))

    def client(**kw: Any) -> HttpClient:
        return HttpClient(transport=httpx.HTTPTransport(verify=tls[1]), **kw)

    monkeypatch.setattr(regmod, "HttpClient", client)
    options = ScanOptions(
        cache_dir=tmp_path / "cache", vuln_sources=(), eol=False, result_cache=True
    )
    target = f"registry:{reg.ref()}"
    runs: list[list[str]] = []
    for _ in range(2):
        runs.append([])
        report = scan(target, options, progress=lambda e: runs[-1].append(e.stage), strict=True)
    assert "Reading package databases" in runs[0]
    assert "Reading package databases" not in runs[1]  # the stored inventory was re-used
    assert report.metadata.target.digest
    assert report.metadata.target.digest.startswith("sha256:")
    assert len(ResultCache.under(options.cache_dir).entries()) == 1


def test_default_tls_refuses_unknown_ca(
    reg: FakeRegistry, nocreds: CredentialStore, scratch: Path
) -> None:
    """Without the test CA the real (system) trust store rejects the server."""
    publish(reg, single=True)
    with HttpClient(retries=0, timeout=5) as plain, pytest.raises(TargetError, match="registry"):
        pull(reg, plain, nocreds)
    assert imgbuild.leftovers(scratch) == []


def test_multi_arch_index_platform_selection(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, scratch: Path
) -> None:
    raws = imgbuild.default_layers()
    publish(reg, [("amd64", None, raws), ("arm64", "v8", raws[:2])])
    for plat, has_app in (("linux/amd64", True), ("linux/arm64", False), ("arm64", False)):
        opened = pull(reg, http, nocreds, platform=plat)
        try:
            assert ("app:x" in opened.fs.read_text("/etc/passwd")) is has_app
            assert opened.target.platform.startswith(Platform.parse(plat).__str__()[:11])
        finally:
            opened.fs.close()
    with pytest.raises(TargetError, match=r"available: linux/amd64, linux/arm64/v8"):
        pull(reg, http, nocreds, platform="linux/s390x")
    # the attestation manifest is never fetched
    att = [d for d, (_, m) in reg.manifests.items() if b'"layers":[]' in reg.manifests[d][0]]
    assert att
    assert not any(att[0] in r[1] for r in reg.requests)
    assert imgbuild.leftovers(scratch) == []


def test_pinned_digest(reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore) -> None:
    digest = publish(reg, single=True)
    reg.repo = "lab/app"
    ref = f"{reg.host}/{reg.repo}@{digest}"
    ws = Workspace()
    opened = open_registry(ref, ws, reference=ref, http=http, credentials=nocreds)
    try:
        assert opened.target.digest == digest
    finally:
        opened.fs.close()
    assert ws._closed


# --------------------------------------------------------------------------- auth
def test_bearer_anonymous_token(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore
) -> None:
    publish(reg, single=True)
    reg.auth = "bearer"
    pull(reg, http, nocreds).fs.close()
    tokens = reg.hits("/token")
    assert len(tokens) == 1  # one token reused for every request
    query = tokens[0][1]
    assert "scope=repository%3Alab%2Fapp%3Apull" in query  # never the challenge's push scope
    assert "service=fake.test" in query
    assert "authorization" not in tokens[0][2]


def test_bearer_with_config_credentials(
    reg: FakeRegistry, http: HttpClient, tmp_path: Path
) -> None:
    publish(reg, single=True)
    reg.auth, reg.users = "bearer", {"alice": "s3cret"}
    auth = base64.b64encode(b"alice:s3cret").decode()
    store = creds_with(tmp_path, {"auths": {reg.host: {"auth": auth}}})
    pull(reg, http, store).fs.close()
    assert reg.hits("/token")[0][2]["authorization"].startswith("Basic ")
    # the registry only ever sees the bearer token, not the password
    assert all(r[2].get("authorization", "Bearer").startswith("Bearer") for r in reg.hits("/v2/"))


def test_bearer_wrong_and_missing_credentials(
    reg: FakeRegistry, http: HttpClient, tmp_path: Path, nocreds: CredentialStore, scratch: Path
) -> None:
    publish(reg, single=True)
    reg.auth, reg.users = "bearer", {"alice": "s3cret"}
    with pytest.raises(TargetError, match="no credentials found"):
        pull(reg, http, nocreds)
    store = creds_with(tmp_path, {"auths": {reg.host: {"username": "alice", "password": "x"}}})
    with pytest.raises(TargetError, match="rejected") as err:
        pull(reg, http, store)
    assert "s3cret" not in str(err.value)
    assert "x" not in str(err.value).split(":")[-1]
    assert imgbuild.leftovers(scratch) == []


def test_identity_token_refresh_flow(reg: FakeRegistry, http: HttpClient, tmp_path: Path) -> None:
    publish(reg, single=True)
    reg.auth, reg.refresh_tokens = "bearer", {"refresh-123"}
    store = creds_with(tmp_path, {"auths": {reg.host: {"identitytoken": "refresh-123"}}})
    pull(reg, http, store).fs.close()
    posts = [r for r in reg.requests if r[0] == "POST"]
    assert len(posts) == 1
    assert b"grant_type=refresh_token" in posts[0][3]
    assert b"scope=repository%3Alab%2Fapp%3Apull" in posts[0][3]


def test_basic_auth_registry(
    reg: FakeRegistry, http: HttpClient, tmp_path: Path, nocreds: CredentialStore
) -> None:
    publish(reg, single=True)
    reg.auth, reg.users = "basic", {"bob": "pw"}
    with pytest.raises(TargetError, match="denied"):
        pull(reg, http, nocreds)
    entry = {"username": "bob", "password": "pw"}
    store = creds_with(tmp_path, {"auths": {f"https://{reg.host}": entry}})
    pull(reg, http, store).fs.close()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell helper")
def test_credential_helper(
    reg: FakeRegistry, http: HttpClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    publish(reg, single=True)
    reg.auth, reg.users = "bearer", {"carol": "helper-pw"}
    bindir = tmp_path / "bin"
    bindir.mkdir()
    seen = tmp_path / "stdin.txt"
    helper = bindir / "docker-credential-fake"
    helper.write_text(
        "#!/bin/sh\n"
        f'[ "$1" = get ] || exit 3\ncat > "{seen}"\n'
        'printf \'{"ServerURL":"x","Username":"carol","Secret":"helper-pw"}\'\n'
    )
    helper.chmod(helper.stat().st_mode | stat.S_IXUSR)
    store = creds_with(tmp_path, {"credHelpers": {reg.host: "fake"}})
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    pull(reg, http, store).fs.close()
    assert seen.read_text() == reg.host


def test_token_endpoint_misbehaviour(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, scratch: Path
) -> None:
    publish(reg, single=True)
    reg.auth = "bearer"
    for body, match in (
        (b"not json", "invalid token response"),
        (b'{"token": ""}', "no usable token"),
        (b'{"token": "a\\r\\nX-Evil: 1"}', "no usable token"),
        (b'["token"]', "no usable token"),
        (json.dumps({"token": "t" * 20000}).encode(), "no usable token"),
    ):
        reg.token_body = body
        with pytest.raises(TargetError, match=match):
            pull(reg, http, nocreds)
    assert imgbuild.leftovers(scratch) == []


@pytest.mark.parametrize(
    ("realm", "match"),
    [
        ("http://127.0.0.1:{port}/token", "refusing token endpoint"),
        ("https://169.254.169.254/token", "refusing token endpoint"),
        ("https://user@127.0.0.1:{port}/token", "refusing token endpoint"),
        ("https://127.0.0.1:1/token", "refusing token endpoint"),
        ("", "refusing token endpoint"),
    ],
)
def test_hostile_realm(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, realm: str, match: str
) -> None:
    publish(reg, single=True)
    reg.auth = "bearer"
    reg.realm = realm.format(port=reg.port) or None
    if not realm:
        reg.challenge = "Bearer service=x"
    with pytest.raises(TargetError, match=match):
        pull(reg, http, nocreds)


@pytest.mark.parametrize(
    ("challenge", "match"),
    [("", "denied"), ("Negotiate abc", "unsupported auth scheme"), ("garbage", "unsupported")],
)
def test_bad_challenges(
    reg: FakeRegistry,
    http: HttpClient,
    nocreds: CredentialStore,
    challenge: str,
    match: str,
) -> None:
    publish(reg, single=True)
    reg.auth, reg.challenge = "bearer", challenge
    with pytest.raises(TargetError, match=match):
        pull(reg, http, nocreds)


def test_credentials_not_sent_to_foreign_realm(
    reg: FakeRegistry, http: HttpClient, tmp_path: Path
) -> None:
    """A realm on another host only gets an anonymous token request."""
    publish(reg, single=True)
    reg.auth = "bearer"
    reg.realm = f"https://localhost:{reg.port}/token"
    store = creds_with(tmp_path, {"auths": {reg.host: {"username": "a", "password": "b"}}})
    opened = pull(reg, http, store)
    opened.fs.close()
    assert "authorization" not in reg.hits("/token")[0][2]
    assert any("not sending" in w for w in opened.warnings)


# --------------------------------------------------------------------------- integrity
def test_layer_digest_mismatch(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, scratch: Path
) -> None:
    publish(reg, single=True, compression=None)
    manifest = json.loads(reg.manifests[reg.tags["1.0"]][0])
    layer = manifest["layers"][1]["digest"]
    good = reg.blobs[layer]
    reg.tamper[layer] = good[:-1] + bytes([good[-1] ^ 1])  # same size, one bit flipped
    with pytest.raises(TargetError, match="digest mismatch"):
        pull(reg, http, nocreds)
    assert imgbuild.leftovers(scratch) == []


def test_config_and_manifest_tampering(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore
) -> None:
    top = publish(reg)
    inner = json.loads(reg.manifests[top][0])["manifests"][0]["digest"]
    good = reg.manifests[inner][0]
    reg.tamper[inner] = good.replace(b'"schemaVersion": 2', b'"schemaVersion": 3')
    assert reg.tamper[inner] != good
    with pytest.raises(TargetError, match="digest mismatch"):
        pull(reg, http, nocreds)
    # a digest-pinned top-level manifest is verified too
    reg.tamper = {top: reg.manifests[top][0] + b" "}
    ref = f"{reg.host}/{reg.repo}@{top}"
    with Workspace() as ws, pytest.raises(TargetError, match=r"digest mismatch|got"):
        open_registry(ref, ws, reference=ref, http=http, credentials=nocreds)


def test_advertised_digest_must_match(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore
) -> None:
    digest = publish(reg, single=True)
    reg.advertise[digest] = "sha256:" + "0" * 64
    with pytest.raises(TargetError, match="Docker-Content-Digest"):
        pull(reg, http, nocreds)
    reg.advertise[digest] = "not-a-digest"  # junk is ignored, our own hash stands
    pull(reg, http, nocreds).fs.close()


@pytest.mark.parametrize("no_length", [False, True])
def test_oversized_layer(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, scratch: Path, no_length: bool
) -> None:
    publish(reg, single=True, compression=None)
    manifest = json.loads(reg.manifests[reg.tags["1.0"]][0])
    layer = manifest["layers"][0]["digest"]
    reg.tamper[layer] = reg.blobs[layer] + b"\0" * 4096
    reg.no_length = no_length
    with pytest.raises(TargetError, match=r"limit|descriptor"):
        pull(reg, http, nocreds)
    assert imgbuild.leftovers(scratch) == []


def test_short_layer_and_byte_budget(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, scratch: Path
) -> None:
    publish(reg, single=True, compression=None)
    manifest = json.loads(reg.manifests[reg.tags["1.0"]][0])
    layer = manifest["layers"][0]["digest"]
    reg.tamper[layer] = reg.blobs[layer][:-512]
    with pytest.raises(TargetError, match="descriptor says"):
        pull(reg, http, nocreds)
    reg.tamper.clear()
    with pytest.raises(TargetError, match="limit"):
        pull(reg, http, nocreds, max_bytes=8 * 1024)
    assert imgbuild.leftovers(scratch) == []


def test_decompression_bomb_capped(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, scratch: Path
) -> None:
    bomb = imgbuild.tar_bytes([("zeros", "f", b"\0" * (4 << 20))])
    publish(reg, [("amd64", None, [bomb])], single=True, compression="gzip")
    with pytest.raises(TargetError, match="size limit"):
        pull(reg, http, nocreds, max_bytes=1 << 20)
    assert imgbuild.leftovers(scratch) == []


def test_manifest_too_large(
    reg: FakeRegistry,
    http: HttpClient,
    nocreds: CredentialStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    publish(reg, single=True)
    monkeypatch.setattr(regmod, "MAX_JSON", 64)
    with pytest.raises(TargetError, match="limit"):
        pull(reg, http, nocreds)


def test_lying_descriptor_size_is_refused_before_download(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore
) -> None:
    """A layer descriptor claiming 1 TB is refused without fetching it."""
    publish(reg, single=True)
    top = reg.tags["1.0"]
    doc = json.loads(reg.manifests[top][0])
    doc["layers"][0]["size"] = 1 << 40
    reg.tags["1.0"] = reg.put_manifest(json.dumps(doc).encode(), MT_MANIFEST)
    with pytest.raises(TargetError, match="over the limit"):
        pull(reg, http, nocreds)
    assert not reg.hits(doc["layers"][0]["digest"])


# --------------------------------------------------------------------------- redirects
@pytest.mark.parametrize("kind", ["same", "cross"])
def test_blob_redirect_to_storage(
    reg: FakeRegistry, http: HttpClient, tmp_path: Path, kind: str
) -> None:
    publish(reg, single=True)
    reg.auth, reg.users, reg.redirect = "bearer", {"u": "p"}, kind
    store = creds_with(tmp_path, {"auths": {reg.host: {"username": "u", "password": "p"}}})
    pull(reg, http, store).fs.close()
    storage = reg.hits("/_storage/")
    assert storage
    if kind == "cross":  # the storage host never sees the registry token
        assert all("authorization" not in r[2] for r in storage)


@pytest.mark.parametrize(
    ("kind", "match"),
    [
        ("link-local", "refusing redirect"),
        ("http", "refusing redirect"),
        ("port", "refusing redirect"),
        ("loop", "too many redirects"),
        ("manifest", "unexpected HTTP 307"),
    ],
)
def test_bad_redirects(
    reg: FakeRegistry,
    http: HttpClient,
    nocreds: CredentialStore,
    scratch: Path,
    kind: str,
    match: str,
) -> None:
    publish(reg, single=True)
    reg.redirect = kind
    with pytest.raises(TargetError, match=match):
        pull(reg, http, nocreds)
    assert imgbuild.leftovers(scratch) == []


# --------------------------------------------------------------------------- HTTP errors
def test_not_found(reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore) -> None:
    publish(reg, single=True)
    with pytest.raises(TargetError, match=r"manifest 9\.9 not found"):
        pull(reg, http, nocreds, tag="9.9")
    with pytest.raises(TargetError, match="not found in lab/missing"):
        pull(reg, http, nocreds, ref=f"{reg.host}/lab/missing:1.0")


def test_missing_blob(reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore) -> None:
    publish(reg, single=True)
    manifest = json.loads(reg.manifests[reg.tags["1.0"]][0])
    del reg.blobs[manifest["layers"][2]["digest"]]
    with pytest.raises(TargetError, match=r"blob sha256:.* not found"):
        pull(reg, http, nocreds)


def test_rate_limit_then_success(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore
) -> None:
    publish(reg, single=True)
    reg.failures = {"/manifests/": deque([429]), "/blobs/": deque([503, 429])}
    pull(reg, http, nocreds).fs.close()
    assert len(reg.hits("/manifests/1.0")) == 2


@pytest.mark.parametrize("status", [429, 500, 502])
def test_persistent_server_errors(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore, scratch: Path, status: int
) -> None:
    publish(reg, single=True)
    reg.failures = {"/blobs/": deque([-status])}
    with pytest.raises(TargetError, match=f"HTTP {status}"):
        pull(reg, http, nocreds)
    assert imgbuild.leftovers(scratch) == []


def test_unexpected_status(reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore) -> None:
    publish(reg, single=True)
    reg.failures = {"/manifests/": deque([418])}
    with pytest.raises(TargetError, match="unexpected HTTP 418"):
        pull(reg, http, nocreds)
    reg.failures = {"/manifests/": deque([403])}
    with pytest.raises(TargetError, match="denied access"):
        pull(reg, http, nocreds)


# --------------------------------------------------------------------------- hostile content
def _tag_doc(reg: FakeRegistry, doc: Any, media: str = MT_MANIFEST) -> None:
    reg.tags["1.0"] = reg.put_manifest(json.dumps(doc).encode(), media)


@pytest.mark.parametrize(
    ("doc", "match"),
    [
        ({"schemaVersion": 1, "fsLayers": []}, "schema 1"),
        (["not", "an", "object"], "not a JSON object"),
        ({"schemaVersion": 2, "mediaType": "text/plain"}, "unsupported manifest media type"),
        ({"schemaVersion": 2, "manifests": []}, "no usable manifest"),
        (
            {"schemaVersion": 2, "manifests": [{"digest": "sha256:../../etc/passwd"}]},
            "invalid blob digest",
        ),
        ({"schemaVersion": 2, "layers": [], "config": {"digest": "md5:abc"}}, "invalid blob"),
    ],
)
def test_hostile_manifests(
    reg: FakeRegistry,
    http: HttpClient,
    nocreds: CredentialStore,
    scratch: Path,
    doc: Any,
    match: str,
) -> None:
    _tag_doc(reg, doc, MT_INDEX if isinstance(doc, dict) and "manifests" in doc else MT_MANIFEST)
    with pytest.raises(TargetError, match=match):
        pull(reg, http, nocreds)
    assert imgbuild.leftovers(scratch) == []


def test_invalid_json_manifest(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore
) -> None:
    reg.tags["1.0"] = reg.put_manifest(b"{" * 100_000, MT_MANIFEST)
    with pytest.raises(TargetError, match="invalid JSON"):
        pull(reg, http, nocreds)


def test_windows_image_refused(
    reg: FakeRegistry, http: HttpClient, nocreds: CredentialStore
) -> None:
    publish(reg, single=True)
    doc = json.loads(reg.manifests[reg.tags["1.0"]][0])
    cfg = json.loads(reg.blobs[doc["config"]["digest"]])
    cfg["os"] = "windows"
    raw = json.dumps(cfg).encode()
    doc["config"] = {**doc["config"], "digest": reg.put_blob(raw), "size": len(raw)}
    _tag_doc(reg, doc)
    with pytest.raises(TargetError, match="Windows"):
        pull(reg, http, nocreds)


# --------------------------------------------------------------------------- parsing
@pytest.mark.parametrize(
    ("text", "registry", "repo", "tag", "digest", "base"),
    [
        ("alpine", "docker.io", "library/alpine", "latest", None, "https://registry-1.docker.io"),
        ("alpine:3.20", "docker.io", "library/alpine", "3.20", None, None),
        ("docker.io/alpine", "docker.io", "library/alpine", "latest", None, None),
        ("index.docker.io/org/app:1", "docker.io", "org/app", "1", None, None),
        ("bitnami/nginx:1", "docker.io", "bitnami/nginx", "1", None, None),
        ("ghcr.io/org/app:1.0", "ghcr.io", "org/app", "1.0", None, "https://ghcr.io"),
        ("GHCR.io/org/app", "ghcr.io", "org/app", "latest", None, None),
        ("localhost:5000/x", "localhost:5000", "x", "latest", None, "https://localhost:5000"),
        ("localhost/x", "localhost", "x", "latest", None, None),
        ("[::1]:5000/x:2", "[::1]:5000", "x", "2", None, "https://[::1]:5000"),
        (
            "r.example.com/a/b/c@sha256:" + "a" * 64,
            "r.example.com",
            "a/b/c",
            None,
            "sha256:" + "a" * 64,
            None,
        ),
    ],
)
def test_reference_parsing(
    text: str, registry: str, repo: str, tag: str | None, digest: str | None, base: str | None
) -> None:
    ref = ImageReference.parse(text)
    assert (ref.registry, ref.repository, ref.tag, ref.digest) == (registry, repo, tag, digest)
    if base:
        assert ref.base_url == base
    assert ImageReference.parse(str(ref)) == ref  # canonical form round-trips


@pytest.mark.parametrize(
    "text",
    [
        "",
        "-H=evil",
        "UPPER/case",
        "a" * 600,
        "alpine@sha256:abc",
        "alpine@md5:" + "a" * 32,
        "alpine@sha256:" + "A" * 64,
        "alpine:tag with space",
        "http://evil/x",
        "x/../y",
        "alpine\x00",
        "ghcr.io/org/app:" + "t" * 200,
    ],
)
def test_reference_rejected(text: str) -> None:
    with pytest.raises(TargetError):
        ImageReference.parse(text)
    with pytest.raises(TargetError):
        parse_target(f"registry:{text}")


def test_parse_target_registry() -> None:
    ts = parse_target("registry:alpine:3.20")
    assert (ts.scheme, ts.reference) == ("registry", "alpine:3.20")
    assert parse_target("REGISTRY:alpine").scheme == "registry"
    with pytest.raises(TargetError, match="requires an image reference"):
        parse_target("registry:")


def test_challenge_parsing() -> None:
    c = Challenge.parse(
        'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",'
        'scope="repository:library/alpine:pull",error="a \\"quoted\\" thing", bare=x1'
    )
    assert c.scheme == "bearer"
    assert c.params["realm"] == "https://auth.docker.io/token"
    assert c.params["service"] == "registry.docker.io"
    assert c.params["error"] == 'a "quoted" thing'
    assert c.params["bare"] == "x1"
    assert Challenge.parse("").scheme == ""
    assert Challenge.parse("Basic").params == {}
    assert Challenge.parse("Bearer " + "x=" * 100_000).scheme == "bearer"


@pytest.mark.parametrize(
    ("realm", "registry", "ok"),
    [
        ("auth.docker.io", "registry-1.docker.io", True),
        ("gitlab.com", "registry.gitlab.com", True),
        ("ghcr.io", "ghcr.io", True),
        ("127.0.0.1", "127.0.0.1", True),
        ("evil.com", "registry-1.docker.io", False),
        ("docker.io.evil.com", "registry-1.docker.io", False),
        ("0.0.1", "127.0.0.1", False),
        ("com", "ghcr.com", False),
        ("io", "ghcr.io", False),
    ],
)
def test_same_site(realm: str, registry: str, ok: bool) -> None:
    assert _same_site(realm, registry) is ok
