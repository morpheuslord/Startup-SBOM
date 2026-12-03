"""``scan --sign``: keyless Sigstore bundles next to SBOM/VEX files (signer mocked)."""

from __future__ import annotations

import hashlib
import importlib.machinery
import json
import stat
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from startup_sbom import cli
from startup_sbom.errors import OutputError
from startup_sbom.report.sign import BUNDLE_SUFFIX, SIGNABLE_FORMATS, TOKEN_ENV, ReportSigner

runner = CliRunner()
BASE = ["--sources", "none", "--no-eol", "--no-epss", "--no-kev", "--no-language-packages"]


class FakeSigstore:
    """Stands in for the sigstore package: records what the signer asked for."""

    def __init__(self) -> None:
        self.tokens: list[str] = []
        self.signed: list[bytes] = []
        self.detected: str | None = None
        self.interactive_logins = 0
        self.contexts = 0
        self.fail_on_sign = False

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = self

        class Error(Exception):
            pass

        class Bundle:
            def __init__(self, data: bytes) -> None:
                self.digest = hashlib.sha256(data).hexdigest()

            def to_json(self) -> str:
                return json.dumps({"mediaType": "fake-bundle", "sha256": self.digest})

        class Signer:
            def sign_artifact(self, data: bytes) -> Bundle:
                if fake.fail_on_sign:
                    raise Error("rekor unavailable")
                fake.signed.append(data)
                return Bundle(data)

        class IdentityToken:
            def __init__(self, raw: str) -> None:
                if raw == "malformed":
                    raise Error("identity token is malformed")
                fake.tokens.append(raw)

        class _SigningConfig:
            def get_oidc_url(self) -> str:
                return "https://oauth2.sigstore.dev/auth"

        class ClientTrustConfig:
            signing_config = _SigningConfig()

            @classmethod
            def production(cls) -> ClientTrustConfig:
                return cls()

        class Issuer:
            def __init__(self, url: str) -> None:
                assert url.startswith("https://")

            def identity_token(self) -> IdentityToken:
                fake.interactive_logins += 1
                return IdentityToken("browser-token")

        class SigningContext:
            @classmethod
            def from_trust_config(cls, trust: ClientTrustConfig) -> SigningContext:
                fake.contexts += 1
                return cls()

            @contextmanager
            def signer(self, token: IdentityToken) -> Iterator[Signer]:
                yield Signer()

        def module(name: str, **attrs: Any) -> types.ModuleType:
            mod = types.ModuleType(name)
            mod.__spec__ = importlib.machinery.ModuleSpec(name, None)
            for key, value in attrs.items():
                setattr(mod, key, value)
            monkeypatch.setitem(sys.modules, name, mod)
            return mod

        module("sigstore")
        module("sigstore.errors", Error=Error)
        module("sigstore.models", ClientTrustConfig=ClientTrustConfig)
        module(
            "sigstore.oidc",
            IdentityToken=IdentityToken,
            Issuer=Issuer,
            detect_credential=lambda: fake.detected,
        )
        module("sigstore.sign", SigningContext=SigningContext)


@pytest.fixture
def sigstore(monkeypatch: pytest.MonkeyPatch) -> FakeSigstore:
    monkeypatch.delenv(TOKEN_ENV, raising=False)
    fake = FakeSigstore()
    fake.install(monkeypatch)
    return fake


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    out = {
        "cyclonedx": tmp_path / "sbom.cdx.json",
        "cdx-vex": tmp_path / "vex.cdx.json",
        "json": tmp_path / "report.json",
    }
    for fmt, path in out.items():
        path.write_text(json.dumps({"format": fmt}))
    return out


# --------------------------------------------------------------------------- preflight
def test_preflight_accepts_a_signable_request(sigstore: FakeSigstore) -> None:
    ReportSigner.preflight(["json", "cyclonedx"], offline=False, to_stdout=False)


@pytest.mark.parametrize(
    ("formats", "offline", "stdout", "message"),
    [
        (["cyclonedx"], False, True, "cannot sign '-o -'"),
        (["cyclonedx"], True, False, "drop --offline"),
        (["json", "sarif"], False, False, "needs an SBOM or VEX format"),
        ([], False, False, "needs an SBOM or VEX format"),
    ],
)
def test_preflight_refusals(
    sigstore: FakeSigstore, formats: list[str], offline: bool, stdout: bool, message: str
) -> None:
    with pytest.raises(OutputError, match=message):
        ReportSigner.preflight(formats, offline=offline, to_stdout=stdout)


def test_preflight_without_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "sigstore", None)
    with pytest.raises(OutputError, match=r"startup-sbom\[sign\]"):
        ReportSigner.preflight(["spdx"], offline=False, to_stdout=False)


def test_signable_formats_are_sboms_and_vex() -> None:
    assert {"cyclonedx", "spdx", "spdx3", "openvex", "cdx-vex", "csaf-vex"} == SIGNABLE_FORMATS


@pytest.mark.parametrize(
    ("name", "bundle"),
    [
        ("sbom.cdx.json", "sbom.cdx.json.sigstore.json"),
        ("vex.openvex.json", "vex.openvex.json.sigstore.json"),
        ("odd name.json", "odd name.json.sigstore.json"),
    ],
)
def test_bundle_path(tmp_path: Path, name: str, bundle: str) -> None:
    assert ReportSigner.bundle_path(tmp_path / name) == tmp_path / bundle
    assert bundle.endswith(BUNDLE_SUFFIX)


# --------------------------------------------------------------------------- signing
def test_signs_only_sbom_and_vex_files(sigstore: FakeSigstore, files: dict[str, Path]) -> None:
    written = ReportSigner("ci-token").sign_reports(files)
    assert written == [
        ReportSigner.bundle_path(files["cyclonedx"]),
        ReportSigner.bundle_path(files["cdx-vex"]),
    ]
    assert not ReportSigner.bundle_path(files["json"]).exists()
    for fmt in ("cyclonedx", "cdx-vex"):
        bundle = json.loads(ReportSigner.bundle_path(files[fmt]).read_text())
        assert bundle["sha256"] == hashlib.sha256(files[fmt].read_bytes()).hexdigest()
        if sys.platform != "win32":
            mode = stat.S_IMODE(ReportSigner.bundle_path(files[fmt]).stat().st_mode)
            assert mode == 0o600
    assert sigstore.tokens == ["ci-token"]
    assert sigstore.contexts == 1  # one session, one certificate for every file


def test_nothing_to_sign_opens_no_session(sigstore: FakeSigstore, files: dict[str, Path]) -> None:
    assert ReportSigner("t").sign_reports({"json": files["json"]}) == []
    assert ReportSigner("t").sign_reports({}) == []
    assert sigstore.contexts == 0


def test_token_from_environment(
    sigstore: FakeSigstore, files: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TOKEN_ENV, "env-token")
    sigstore.detected = "ambient-token"
    ReportSigner().sign_reports(files)
    assert sigstore.tokens == ["env-token"]  # the explicit token beats the ambient one


def test_ambient_ci_credential(sigstore: FakeSigstore, files: dict[str, Path]) -> None:
    sigstore.detected = "ambient-token"
    ReportSigner(interactive=False).sign_reports(files)
    assert sigstore.tokens == ["ambient-token"]
    assert sigstore.interactive_logins == 0


def test_interactive_browser_flow_on_a_terminal(
    sigstore: FakeSigstore, files: dict[str, Path]
) -> None:
    ReportSigner(interactive=True).sign_reports(files)
    assert sigstore.interactive_logins == 1
    assert sigstore.tokens == ["browser-token"]


def test_no_identity_without_a_terminal(sigstore: FakeSigstore, files: dict[str, Path]) -> None:
    with pytest.raises(OutputError, match="no OIDC identity"):
        ReportSigner(interactive=False).sign_reports(files)
    assert not any(p.name.endswith(BUNDLE_SUFFIX) for p in files["json"].parent.iterdir())


def test_sigstore_errors_become_output_errors_and_write_nothing(
    sigstore: FakeSigstore, files: dict[str, Path]
) -> None:
    sigstore.fail_on_sign = True
    with pytest.raises(OutputError, match="rekor unavailable"):
        ReportSigner("t").sign_reports(files)
    assert not ReportSigner.bundle_path(files["cyclonedx"]).exists()
    with pytest.raises(OutputError, match="malformed"):
        ReportSigner("malformed").sign_reports(files)


def test_missing_file_is_reported(sigstore: FakeSigstore, files: dict[str, Path]) -> None:
    files["cyclonedx"].unlink()
    with pytest.raises(OutputError, match="cannot read"):
        ReportSigner("t").sign_reports(files)


def test_missing_extra_at_signing_time(
    monkeypatch: pytest.MonkeyPatch, files: dict[str, Path]
) -> None:
    monkeypatch.setitem(sys.modules, "sigstore.errors", None)
    with pytest.raises(OutputError, match=r"startup-sbom\[sign\]"):
        ReportSigner("t").sign_reports(files)


def test_refuses_to_write_a_bundle_through_a_symlink(
    sigstore: FakeSigstore, files: dict[str, Path], tmp_path: Path
) -> None:
    victim = tmp_path / "victim"
    victim.write_text("keep")
    try:
        ReportSigner.bundle_path(files["cyclonedx"]).symlink_to(victim)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(OutputError, match="symlink"):
        ReportSigner("t").sign_reports(files)
    assert victim.read_text() == "keep"


# --------------------------------------------------------------------------- CLI
@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "root"
    (r / "etc").mkdir(parents=True)
    (r / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    return r


def test_scan_sign_writes_bundles(
    sigstore: FakeSigstore, root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TOKEN_ENV, "cli-token")
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app,
        ["scan", f"dir:{root}", *BASE, "-f", "cyclonedx", "-f", "openvex", "-f", "json",
         "-o", str(out), "--sign", "--no-live"],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert (out / "sbom.cdx.json.sigstore.json").is_file()
    assert (out / "vex.openvex.json.sigstore.json").is_file()
    assert not (out / "report.json.sigstore.json").exists()
    assert "sbom.cdx.json.sigstore.json" in result.output.replace("\n", "")  # wrapped
    assert sigstore.tokens == ["cli-token"]


@pytest.mark.parametrize(
    "extra",
    [
        ["-f", "json"],  # nothing to sign
        ["-f", "cyclonedx", "--offline"],
        ["-f", "cyclonedx", "-o", "-"],
    ],
)
def test_scan_sign_usage_errors_fail_before_scanning(
    sigstore: FakeSigstore, root: Path, extra: list[str]
) -> None:
    result = runner.invoke(cli.app, ["scan", f"dir:{root}", *BASE, *extra, "--sign"])
    assert result.exit_code == 2, result.output
    assert sigstore.contexts == 0
