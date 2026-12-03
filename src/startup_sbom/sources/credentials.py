"""Registry credentials from the Docker client config and credential helpers.

Lookup follows the Docker CLI: ``credHelpers[<registry>]``, then ``credsStore``,
then ``auths`` in ``$DOCKER_CONFIG/config.json`` (default ``~/.docker/config.json``).
When none of them knows the registry, the matching well-known helper is tried for
Amazon ECR (``ecr-login``), Google (``gcloud``) and Azure (``acr-env``) registries,
but only if it is installed.

Helpers are the only programs started here: ``docker-credential-<name> get``,
resolved through ``PATH`` to an absolute path, run as an argv list with the
registry address on stdin, a timeout and an output cap.  Secrets are never
logged, never put in warnings and never shown by ``repr``.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from startup_sbom.errors import TargetError
from startup_sbom.sources.engine import run_capture
from startup_sbom.sources.validate import clean

log = logging.getLogger(__name__)

HELPER_TIMEOUT = 30.0
MAX_HELPER_OUTPUT = 64 * 1024
MAX_CONFIG_BYTES = 4 * 1024 * 1024
MAX_SECRET_LEN = 16 * 1024
HELPER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

DOCKER_HUB = "docker.io"
#: Keys the Docker CLI has used for Docker Hub; the first is what helpers expect.
DOCKER_HUB_KEYS = ("https://index.docker.io/v1/", "index.docker.io", "docker.io")
#: Helpers tried for well-known registries when the config names none.
WELL_KNOWN_HELPERS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^[0-9]{12}\.dkr\.ecr(-fips)?\.[a-z0-9-]+\.amazonaws\.com(\.cn)?$"), "ecr-login"),
    (re.compile(r"^(?:[a-z]+\.)?gcr\.io$|^[a-z0-9-]+-docker\.pkg\.dev$"), "gcloud"),
    (re.compile(r"^[a-z0-9]+\.azurecr\.(?:io|cn|us)$"), "acr-env"),
)
_NOT_FOUND = re.compile(rb"credentials not found|not found in native keychain", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Credentials:
    """A username and secret for one registry.

    ``identity`` marks an OAuth2 refresh token (``identitytoken`` in the config, or a
    helper answering with the username ``<token>``); it is exchanged at the token
    endpoint and never sent as Basic auth.
    """

    username: str
    secret: str = field(repr=False)
    identity: bool = False
    source: str = ""

    def basic(self) -> str:
        """The ``Authorization`` header value for Basic auth."""
        raw = f"{self.username}:{self.secret}".encode()
        return "Basic " + base64.b64encode(raw).decode("ascii")


def _usable(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > MAX_SECRET_LEN:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return None
    return value


class CredentialStore:
    """Looks up registry credentials the way ``docker pull`` would."""

    def __init__(self, config_dir: str | os.PathLike[str] | None = None) -> None:
        base = config_dir or os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker"
        self.path = Path(base) / "config.json"
        self.warnings: list[str] = []
        self.config = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            with self.path.open("rb") as f:
                raw = f.read(MAX_CONFIG_BYTES + 1)
        except FileNotFoundError:
            return {}
        except OSError as exc:
            self.warnings.append(f"cannot read Docker config {self.path}: {exc.strerror}")
            return {}
        if len(raw) > MAX_CONFIG_BYTES:
            self.warnings.append(f"Docker config {self.path} is too large; ignored")
            return {}
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            self.warnings.append(f"Docker config {self.path} is not valid JSON; ignored")
            return {}
        return data if isinstance(data, dict) else {}

    @staticmethod
    def keys_for(registry: str) -> tuple[str, ...]:
        """Config keys that may name ``registry`` (``host[:port]`` or ``docker.io``)."""
        if registry == DOCKER_HUB:
            return DOCKER_HUB_KEYS
        return (registry, f"https://{registry}", f"https://{registry}/", f"http://{registry}")

    def lookup(self, registry: str) -> Credentials | None:
        """Credentials for ``registry``, or ``None`` to pull anonymously."""
        keys = self.keys_for(registry)
        server = keys[0]
        helpers = self.config.get("credHelpers")
        if isinstance(helpers, dict):
            for key in keys:
                if isinstance(helpers.get(key), str):
                    found = self.from_helper(helpers[key], server)
                    if found is not None:
                        return found
        store = self.config.get("credsStore")
        if isinstance(store, str) and store:
            found = self.from_helper(store, server)
            if found is not None:
                return found
        found = self._from_auths(keys)
        if found is not None:
            return found
        host = registry.rsplit(":", 1)[0] if registry.count(":") == 1 else registry
        for pattern, name in WELL_KNOWN_HELPERS:
            if pattern.match(host) and shutil.which(f"docker-credential-{name}"):
                return self.from_helper(name, server)
        return None

    def _from_auths(self, keys: tuple[str, ...]) -> Credentials | None:
        auths = self.config.get("auths")
        if not isinstance(auths, dict):
            return None
        for key in keys:
            entry = auths.get(key)
            if not isinstance(entry, dict):
                continue
            token = _usable(entry.get("identitytoken"))
            if token is not None:
                return Credentials("<token>", token, identity=True, source="config")
            user, secret = _usable(entry.get("username")), _usable(entry.get("password"))
            if user is None and isinstance(entry.get("auth"), str):
                try:
                    decoded = base64.b64decode(entry["auth"], validate=True).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError):
                    self.warnings.append(f"Docker config entry for {clean(key, 200)} is malformed")
                    continue
                name, sep, pw = decoded.partition(":")
                user, secret = (_usable(name), _usable(pw)) if sep else (None, None)
            if user is not None and secret is not None:
                return Credentials(user, secret, source="config")
        return None

    def from_helper(self, name: str, server: str) -> Credentials | None:
        """Ask ``docker-credential-<name>`` for ``server``; failures mean no credentials."""
        if not HELPER_NAME_RE.match(name):
            self.warnings.append(f"ignoring invalid credential helper name {clean(name, 64)!r}")
            return None
        program = f"docker-credential-{name}"
        path = shutil.which(program)
        if path is None:
            self.warnings.append(f"credential helper {program} not found on PATH")
            return None
        try:
            rc, out, err = run_capture(
                [os.path.abspath(path), "get"],
                timeout=HELPER_TIMEOUT,
                max_bytes=MAX_HELPER_OUTPUT,
                stdin=server.encode(),
            )
        except TargetError as exc:
            self.warnings.append(f"credential helper {program} failed: {exc}")
            return None
        if rc != 0:
            if not _NOT_FOUND.search(out + err):
                # stderr is not shown: a broken helper might echo what it read
                self.warnings.append(f"credential helper {program} exited with status {rc}")
            return None
        try:
            data = json.loads(out)
        except (ValueError, RecursionError):
            self.warnings.append(f"credential helper {program} returned invalid JSON")
            return None
        if not isinstance(data, dict):
            return None
        user, secret = _usable(data.get("Username")), _usable(data.get("Secret"))
        if user is None or secret is None:
            return None
        log.debug("registry login for %s found through %s", server, program)
        return Credentials(user, secret, identity=user == "<token>", source=program)
