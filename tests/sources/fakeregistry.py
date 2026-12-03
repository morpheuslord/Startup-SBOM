"""An in-process HTTPS registry that speaks enough of the OCI distribution API for tests.

It serves manifests, blobs and a token endpoint over real TLS (a throwaway CA made
with ``cryptography``), so the client code runs exactly as it does against a real
registry: certificate checks, 401 challenges, bearer tokens, redirects to "blob
storage", retries and size/digest checks.  Every knob is a plain attribute.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import ssl
import threading
from collections import deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

MT_INDEX = "application/vnd.oci.image.index.v1+json"
MT_MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def make_ca(tmp: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """A throwaway CA and a leaf for 127.0.0.1/localhost: ``(server_ctx, client_ctx)``."""
    now = dt.datetime.now(dt.UTC)

    def name(cn: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(name("startup-sbom test CA"))
        .issuer_name(name("startup-sbom test CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name("localhost"))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = tmp / "ca.pem"
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    chain = tmp / "leaf.pem"
    chain.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + leaf.public_bytes(serialization.Encoding.PEM)
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(chain)
    client = ssl.create_default_context(cafile=str(ca_pem))
    return server, client


def digest_of(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


@dataclass
class FakeRegistry:
    """Registry state and behaviour switches (all public, set them from a test)."""

    repo: str = "lab/app"
    manifests: dict[str, tuple[bytes, str]] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    blobs: dict[str, bytes] = field(default_factory=dict)
    #: None (open), "bearer" or "basic"
    auth: str | None = None
    #: the token endpoint (or basic auth) insists on these credentials
    users: dict[str, str] = field(default_factory=dict)
    refresh_tokens: set[str] = field(default_factory=set)
    #: overrides for the bearer challenge
    realm: str | None = None
    challenge: str | None = None
    token_body: bytes | None = None
    #: None, "same", "cross", "link-local", "http", "loop", "manifest"
    redirect: str | None = None
    #: path fragment -> statuses to answer before serving normally
    failures: dict[str, deque[int]] = field(default_factory=dict)
    retry_after: str = "0"
    #: digest -> bytes served instead of the real content
    tamper: dict[str, bytes] = field(default_factory=dict)
    advertise: dict[str, str] = field(default_factory=dict)
    no_length: bool = False
    requests: list[tuple[str, str, dict[str, str], bytes]] = field(default_factory=list)
    port: int = 0
    _tokens: set[str] = field(default_factory=set)

    # -- content -----------------------------------------------------------
    def put_blob(self, data: bytes) -> str:
        d = digest_of(data)
        self.blobs[d] = data
        return d

    def put_manifest(self, data: bytes, media: str, tag: str | None = None) -> str:
        d = digest_of(data)
        self.manifests[d] = (data, media)
        if tag:
            self.tags[tag] = d
        return d

    def load_layout(self, files: dict[str, bytes], tag: str) -> str:
        """Import an OCI layout from ``imgbuild.oci_files``; the top index becomes ``tag``."""
        top = json.loads(files["index.json"])
        for name, data in files.items():
            if not name.startswith("blobs/"):
                continue
            try:
                doc = json.loads(data)
            except (ValueError, UnicodeDecodeError):
                doc = None
            if isinstance(doc, dict) and ("manifests" in doc or "layers" in doc):
                media = doc.get("mediaType") or (MT_INDEX if "manifests" in doc else MT_MANIFEST)
                self.put_manifest(data, media)
            else:
                self.put_blob(data)
        raw = json.dumps(top).encode()
        return self.put_manifest(raw, MT_INDEX, tag)

    @property
    def base(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    @property
    def host(self) -> str:
        return f"127.0.0.1:{self.port}"

    def ref(self, tag: str = "1.0") -> str:
        return f"{self.host}/{self.repo}:{tag}"

    def hits(self, fragment: str) -> list[tuple[str, str, dict[str, str], bytes]]:
        return [r for r in self.requests if fragment in r[1]]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    reg: FakeRegistry

    def log_message(self, *args: Any) -> None:
        pass

    # -- plumbing ----------------------------------------------------------
    def _reply(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            # Some values echo the request (Location, scopes); never let one split the response.
            if any(c in k + v for c in "\r\n"):
                raise ValueError(f"refusing a header with a line break: {k!r}")
            self.send_header(k, v)
        if self.reg.no_length and status == 200:
            self.send_header("Connection", "close")
            self.close_connection = True
        else:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _record(self) -> tuple[str, dict[str, str], bytes]:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers = {k.lower(): v for k, v in self.headers.items()}
        self.reg.requests.append((self.command, self.path, headers, body))
        return urlsplit(self.path).path, headers, body

    def _injected_failure(self, path: str) -> bool:
        for fragment, queue in self.reg.failures.items():
            if fragment in path and queue:
                status = queue[0] if len(queue) == 1 and queue[0] < 0 else queue.popleft()
                self._reply(abs(status), b"{}", {"Retry-After": self.reg.retry_after})
                return True
        return False

    def _basic_ok(self, headers: dict[str, str]) -> bool:
        value = headers.get("authorization", "")
        if not value.startswith("Basic "):
            return False
        user, _, pw = base64.b64decode(value[6:]).decode().partition(":")
        return self.reg.users.get(user) == pw

    def _authorised(self, headers: dict[str, str]) -> bool:
        reg = self.reg
        if reg.auth is None:
            return True
        if reg.auth == "basic":
            return self._basic_ok(headers)
        value = headers.get("authorization", "")
        return value.startswith("Bearer ") and value[7:] in reg._tokens

    def _challenge(self) -> dict[str, str]:
        reg = self.reg
        if reg.challenge is not None:
            return {"WWW-Authenticate": reg.challenge} if reg.challenge else {}
        if reg.auth == "basic":
            return {"WWW-Authenticate": 'Basic realm="fake"'}
        realm = reg.realm or f"{reg.base}/token"
        return {
            "WWW-Authenticate": (
                f'Bearer realm="{realm}",service="fake.test",scope="repository:{reg.repo}:push"'
            )
        }

    # -- routes ------------------------------------------------------------
    def do_POST(self) -> None:
        path, _headers, body = self._record()
        if path != "/token":
            self._reply(404)
            return
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
        if form.get("grant_type") != "refresh_token" or (
            form.get("refresh_token") not in self.reg.refresh_tokens
        ):
            self._reply(401, b'{"errors":[{"code":"UNAUTHORIZED"}]}')
            return
        self._issue({"access_token": f"tok-{len(self.reg._tokens)}"})

    def _issue(self, doc: dict[str, str]) -> None:
        token = doc.get("token") or doc.get("access_token") or ""
        self.reg._tokens.add(token)
        body = self.reg.token_body if self.reg.token_body is not None else json.dumps(doc).encode()
        self._reply(200, body, {"Content-Type": "application/json"})

    def do_GET(self) -> None:
        path, headers, _ = self._record()
        reg = self.reg
        if self._injected_failure(path):
            return
        if path == "/token":
            if reg.users and not self._basic_ok(headers):
                self._reply(401, b'{"errors":[{"code":"UNAUTHORIZED"}]}')
                return
            self._issue({"token": f"tok-{len(reg._tokens)}"})
            return
        if path.startswith("/_storage/"):
            if "authorization" in headers and headers.get("host", "").startswith("localhost"):
                self._reply(400, b"credentials leaked to storage")
                return
            self._serve_blob(path.rsplit("/", 1)[1])
            return
        prefix = f"/v2/{reg.repo}/"
        if not path.startswith(prefix):
            self._reply(404, b'{"errors":[{"code":"NAME_UNKNOWN"}]}')
            return
        if not self._authorised(headers):
            self._reply(401, b'{"errors":[{"code":"UNAUTHORIZED"}]}', self._challenge())
            return
        kind, _, ref = path[len(prefix) :].partition("/")
        if kind == "manifests":
            self._serve_manifest(ref)
        elif kind == "blobs":
            self._serve_blob(ref, redirect=True)
        else:
            self._reply(404)

    def _serve_manifest(self, ref: str) -> None:
        reg = self.reg
        if reg.redirect == "manifest":
            self._reply(307, headers={"Location": f"{reg.base}/_storage/{ref}"})
            return
        digest = reg.tags.get(ref, ref)
        if digest not in reg.manifests:
            self._reply(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')
            return
        data, media = reg.manifests[digest]
        data = reg.tamper.get(digest, data)
        self._reply(
            200,
            data,
            {"Content-Type": media, "Docker-Content-Digest": reg.advertise.get(digest, digest)},
        )

    def _serve_blob(self, digest: str, *, redirect: bool = False) -> None:
        reg = self.reg
        if redirect and reg.redirect and reg.redirect != "manifest":
            target = {
                "same": f"{reg.base}/_storage/{digest}?sig=abc",
                "cross": f"https://localhost:{reg.port}/_storage/{digest}",
                "link-local": f"https://169.254.169.254/_storage/{digest}",
                "http": f"http://127.0.0.1:{reg.port}/_storage/{digest}",
                "loop": f"/v2/{reg.repo}/blobs/{digest}",
                "port": f"https://127.0.0.1:1/_storage/{digest}",
            }[reg.redirect]
            self._reply(307, headers={"Location": target})
            return
        data = reg.blobs.get(digest) or (reg.manifests.get(digest) or (None, ""))[0]
        if data is None:
            self._reply(404, b'{"errors":[{"code":"BLOB_UNKNOWN"}]}')
            return
        self._reply(200, reg.tamper.get(digest, data), {"Content-Type": "application/octet-stream"})


class RegistryServer:
    """Runs a :class:`FakeRegistry` on 127.0.0.1 over TLS in a background thread."""

    def __init__(self, reg: FakeRegistry, server_ctx: ssl.SSLContext) -> None:
        handler = type("Handler", (_Handler,), {"reg": reg})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.httpd.daemon_threads = True
        self.httpd.socket = server_ctx.wrap_socket(self.httpd.socket, server_side=True)
        reg.port = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
