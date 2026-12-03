"""Keyless Sigstore signatures for the SBOM and VEX files a scan writes (``scan --sign``).

Each signed file gets a Sigstore bundle next to it, ``<file>.sigstore.json``, which
``sigstore verify`` and ``cosign verify-blob --bundle`` check without any key.  The
signing identity is an OIDC token: ``SIGSTORE_ID_TOKEN`` when set, else the CI's
ambient credential (GitHub Actions with ``id-token: write``, GitLab, Buildkite, ...),
else the interactive browser flow on a terminal.

This needs the optional extra ``startup-sbom[sign]`` and talks to Sigstore's
public-good instance (see ``net.SIGSTORE_HOSTS``); it is never used unless asked for.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from startup_sbom.errors import OutputError
from startup_sbom.report.writer import atomic_write

#: Formats that are SBOMs or VEX documents, the files worth signing.
SIGNABLE_FORMATS = frozenset({"cyclonedx", "spdx", "spdx3", "openvex", "cdx-vex", "csaf-vex"})
BUNDLE_SUFFIX = ".sigstore.json"
TOKEN_ENV = "SIGSTORE_ID_TOKEN"  # noqa: S105 - the variable name, not a secret

SignFn = Callable[[bytes], str]


class ReportSigner:
    """Signs report files keyless with Sigstore and writes a bundle beside each one."""

    def __init__(self, identity_token: str | None = None, *, interactive: bool | None = None):
        self.identity_token = identity_token or os.environ.get(TOKEN_ENV) or None
        self.interactive = sys.stdin.isatty() if interactive is None else interactive

    # -- checks before a scan --------------------------------------------------------
    @staticmethod
    def preflight(formats: Iterable[str], *, offline: bool, to_stdout: bool) -> None:
        """Refuse a ``--sign`` request that cannot work, before the scan starts."""
        if to_stdout:
            raise OutputError("--sign writes a bundle next to each file; it cannot sign '-o -'")
        if offline:
            raise OutputError("--sign needs network access to Sigstore; drop --offline")
        if not SIGNABLE_FORMATS & set(formats):
            raise OutputError(
                "--sign needs an SBOM or VEX format: " + ", ".join(sorted(SIGNABLE_FORMATS))
            )
        if importlib.util.find_spec("sigstore") is None:
            raise OutputError("--sign needs the optional extra: pip install 'startup-sbom[sign]'")

    @staticmethod
    def bundle_path(path: Path) -> Path:
        """``sbom.cdx.json`` -> ``sbom.cdx.json.sigstore.json`` (the sigstore default)."""
        return path.with_name(path.name + BUNDLE_SUFFIX)

    # -- signing ------------------------------------------------------------------------
    def sign_reports(self, written: Mapping[str, Path]) -> list[Path]:
        """Sign the SBOM/VEX files among ``format -> path``; returns the bundle paths."""
        targets = [Path(p) for fmt, p in written.items() if fmt in SIGNABLE_FORMATS]
        if not targets:
            return []
        bundles: list[tuple[Path, str]] = []
        with self.session() as sign:
            for path in targets:
                try:
                    data = path.read_bytes()
                except OSError as exc:
                    raise OutputError(f"cannot read {path} for signing: {exc}") from exc
                bundles.append((self.bundle_path(path), sign(data)))
        return [atomic_write(dest, bundle) for dest, bundle in bundles]

    @contextmanager
    def session(self) -> Iterator[SignFn]:
        """One Sigstore signing session: one identity and certificate for every file."""
        try:
            from sigstore.errors import Error as SigstoreError
            from sigstore.models import ClientTrustConfig
            from sigstore.oidc import IdentityToken, Issuer, detect_credential
            from sigstore.sign import SigningContext
        except ImportError as exc:
            raise OutputError(
                "--sign needs the optional extra: pip install 'startup-sbom[sign]'"
            ) from exc
        try:
            trust = ClientTrustConfig.production()
            raw = self.identity_token or detect_credential()
            if raw:
                token = IdentityToken(raw)
            elif self.interactive:
                token = Issuer(trust.signing_config.get_oidc_url()).identity_token()
            else:
                raise OutputError(
                    f"--sign found no OIDC identity: set {TOKEN_ENV}, run in CI with an "
                    "ambient credential (GitHub Actions: permissions id-token: write), or "
                    "run on a terminal for the browser sign-in"
                )
            context = SigningContext.from_trust_config(trust)
            with context.signer(token) as signer:
                yield lambda data: signer.sign_artifact(data).to_json()
        except SigstoreError as exc:
            raise OutputError(f"Sigstore signing failed: {exc}") from exc
