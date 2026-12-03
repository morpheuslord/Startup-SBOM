"""Docker config and credential-helper lookup for registry: targets."""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from startup_sbom.sources import credentials as credmod
from startup_sbom.sources.credentials import Credentials, CredentialStore

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell helpers")


def store(tmp_path: Path, config: object) -> CredentialStore:
    d = tmp_path / "cfg"
    d.mkdir(exist_ok=True)
    raw = config if isinstance(config, bytes) else json.dumps(config).encode()
    (d / "config.json").write_bytes(raw)
    return CredentialStore(d)


def helper(tmp_path: Path, name: str, body: str) -> Path:
    """Write ``docker-credential-<name>`` and return its directory (for PATH)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    path = bindir / f"docker-credential-{name}"
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return bindir


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


# --------------------------------------------------------------------------- config file
def test_no_config_is_anonymous(tmp_path: Path) -> None:
    s = CredentialStore(tmp_path / "missing")
    assert s.lookup("ghcr.io") is None
    assert s.warnings == []


def test_docker_config_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store(tmp_path, {"auths": {"ghcr.io": {"auth": b64("u:p")}}})
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "cfg"))
    found = CredentialStore().lookup("ghcr.io")
    assert found is not None
    assert (found.username, found.secret) == ("u", "p")


@pytest.mark.parametrize(
    ("key", "registry"),
    [
        ("ghcr.io", "ghcr.io"),
        ("https://ghcr.io", "ghcr.io"),
        ("https://ghcr.io/", "ghcr.io"),
        ("https://index.docker.io/v1/", "docker.io"),
        ("docker.io", "docker.io"),
        ("localhost:5000", "localhost:5000"),
    ],
)
def test_auths_key_spellings(tmp_path: Path, key: str, registry: str) -> None:
    s = store(tmp_path, {"auths": {key: {"auth": b64("user:pa:ss")}}})
    found = s.lookup(registry)
    assert found == Credentials("user", "pa:ss", source="config")
    assert s.lookup("other.example.com") is None


def test_auths_forms(tmp_path: Path) -> None:
    s = store(
        tmp_path,
        {
            "auths": {
                "a.io": {"username": "u", "password": "p"},
                "b.io": {"identitytoken": "refresh", "auth": b64("x:y")},
                "c.io": {"auth": "%%%not-base64"},
                "d.io": {"auth": b64("no-colon")},
                "e.io": {"auth": b64("u:")},
                "f.io": "not a dict",
                "g.io": {"username": "u\r\nX: y", "password": "p"},
                "h.io": {"auth": base64.b64encode(b"\xff\xfe:x").decode()},
            }
        },
    )
    assert s.lookup("a.io") == Credentials("u", "p", source="config")
    tok = s.lookup("b.io")
    assert tok is not None
    assert tok.identity
    assert tok == Credentials("<token>", "refresh", identity=True, source="config")
    for host in ("c.io", "d.io", "e.io", "f.io", "g.io", "h.io"):
        assert s.lookup(host) is None, host
    assert any("malformed" in w for w in s.warnings)


@pytest.mark.parametrize(
    "raw",
    [b"not json", b"[1, 2]", b"null", b"{" * 50_000, b"\xff\xfe"],
    ids=lambda v: repr(v)[:40],  # huge inputs: keep test ids under the OS env-var limit
)
def test_broken_config_is_ignored(tmp_path: Path, raw: bytes) -> None:
    s = store(tmp_path, raw)
    assert s.lookup("ghcr.io") is None


def test_huge_config_is_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(credmod, "MAX_CONFIG_BYTES", 10)
    s = store(tmp_path, {"auths": {"ghcr.io": {"auth": b64("u:p")}}})
    assert s.lookup("ghcr.io") is None
    assert any("too large" in w for w in s.warnings)


def test_config_is_a_directory(tmp_path: Path) -> None:
    (tmp_path / "cfg" / "config.json").mkdir(parents=True)
    s = CredentialStore(tmp_path / "cfg")
    assert s.lookup("ghcr.io") is None
    assert s.warnings


def test_secret_never_in_repr() -> None:
    c = Credentials("alice", "hunter2")
    assert "hunter2" not in repr(c)
    assert c.basic() == "Basic " + b64("alice:hunter2")


# --------------------------------------------------------------------------- helpers
@posix_only
def test_helper_order_and_protocol(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = tmp_path / "seen"
    bindir = helper(
        tmp_path,
        "good",
        f'echo "$@" > "{seen}.argv"\ncat > "{seen}"\n'
        'printf \'{"ServerURL":"x","Username":"h","Secret":"s"}\'\n',
    )
    helper(tmp_path, "store", 'printf \'{"Username":"st","Secret":"x"}\'\n')
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    s = store(
        tmp_path,
        {
            "credHelpers": {"ghcr.io": "good"},
            "credsStore": "store",
            "auths": {"ghcr.io": {"auth": b64("file:pw")}, "docker.io": {"auth": b64("f:p")}},
        },
    )
    found = s.lookup("ghcr.io")
    assert found == Credentials("h", "s", source="docker-credential-good")
    assert seen.read_text() == "ghcr.io"
    assert (tmp_path / "seen.argv").read_text().strip() == "get"
    # credsStore beats auths for registries without a credHelpers entry
    hub = s.lookup("docker.io")
    assert hub is not None
    assert hub.username == "st"
    assert seen.read_text() == "ghcr.io"  # the per-registry helper was not asked


@posix_only
def test_helper_identity_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = helper(tmp_path, "tok", 'printf \'{"Username":"<token>","Secret":"r"}\'\n')
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    found = store(tmp_path, {"credsStore": "tok"}).lookup("x.azurecr.io")
    assert found is not None
    assert found.identity


@posix_only
@pytest.mark.parametrize(
    ("body", "warning"),
    [
        ("echo 'credentials not found in native keychain' >&2; exit 1\n", None),
        ("echo 'secret-in-stderr' >&2; exit 2\n", "exited with status 2"),
        ("printf 'not json'\n", "invalid JSON"),
        ("printf '[1]'\n", None),
        ('printf \'{"Username":"","Secret":"x"}\'\n', None),
        ('printf \'{"Username":7,"Secret":"x"}\'\n', None),
        ("head -c 200000 /dev/zero\n", "failed"),
        ("sleep 5\n", "timed out"),
    ],
)
def test_helper_failures_fall_back_to_anonymous(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str, warning: str | None
) -> None:
    monkeypatch.setattr(credmod, "HELPER_TIMEOUT", 0.5)
    bindir = helper(tmp_path, "bad", body)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    s = store(tmp_path, {"credHelpers": {"ghcr.io": "bad"}})
    assert s.lookup("ghcr.io") is None
    if warning is None:
        assert s.warnings == []
    else:
        assert any(warning in w for w in s.warnings), s.warnings
    assert not any("secret-in-stderr" in w for w in s.warnings)


@pytest.mark.parametrize("name", ["../evil", "a b", "-rf", "", "x" * 80, "a/b", "a;b"])
def test_invalid_helper_names_never_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("a helper was run")

    monkeypatch.setattr(credmod, "run_capture", boom)
    s = store(tmp_path, {"credsStore": name, "credHelpers": {"ghcr.io": name}})
    assert s.lookup("ghcr.io") is None


def test_missing_helper_warns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    s = store(tmp_path, {"credsStore": "desktop"})
    assert s.lookup("ghcr.io") is None
    assert any("docker-credential-desktop not found" in w for w in s.warnings)


@posix_only
@pytest.mark.parametrize(
    ("registry", "name"),
    [
        ("123456789012.dkr.ecr.us-east-1.amazonaws.com", "ecr-login"),
        ("123456789012.dkr.ecr-fips.us-gov-west-1.amazonaws.com", "ecr-login"),
        ("gcr.io", "gcloud"),
        ("eu.gcr.io", "gcloud"),
        ("europe-west1-docker.pkg.dev", "gcloud"),
        ("myreg.azurecr.io", "acr-env"),
    ],
)
def test_well_known_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: str, name: str
) -> None:
    bindir = helper(tmp_path, name, 'printf \'{"Username":"AWS","Secret":"pw"}\'\n')
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    found = CredentialStore(tmp_path / "none").lookup(registry)
    assert found is not None
    assert found.source == f"docker-credential-{name}"


@posix_only
@pytest.mark.parametrize(
    "registry",
    [
        "123456789012.dkr.ecr.us-east-1.amazonaws.com.evil.com",
        "evil.com/gcr.io",
        "gcr.io.evil.com",
        "azurecr.io",
        "ghcr.io",
    ],
)
def test_well_known_helpers_not_for_lookalikes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: str
) -> None:
    for name in ("ecr-login", "gcloud", "acr-env"):
        bindir = helper(tmp_path, name, 'printf \'{"Username":"u","Secret":"p"}\'\n')
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    assert CredentialStore(tmp_path / "none").lookup(registry) is None


def test_well_known_helper_absent_is_silent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    s = CredentialStore(tmp_path / "none")
    assert s.lookup("gcr.io") is None
    assert s.warnings == []
