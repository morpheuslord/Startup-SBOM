"""The Helm chart's shell drivers (scan.sh, upload-dtrack.sh) run against stub tools."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None, reason="needs a POSIX shell"
)

CHART = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "startup-sbom"
SCAN_SH = CHART / "files" / "scan.sh"
UPLOAD_SH = CHART / "files" / "upload-dtrack.sh"
D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64
D3 = "sha256:" + "3" * 64

# Stub scanner: logs its argv, fails for targets containing "fail", exits 1 for
# targets containing "gate" (a --fail-on result) and otherwise writes two reports.
STUB_SCANNER = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_LOG"
target=$2
out=""
while [ $# -gt 0 ]; do
  [ "$1" = "-o" ] && out=$2
  shift
done
case "$target" in *fail*) exit 2 ;; esac
mkdir -p "$out"
printf '{}' > "$out/report.json"
printf '{"bomFormat":"CycloneDX"}' > "$out/sbom.cdx.json"
chmod 600 "$out"/*
case "$target" in *gate*) exit 1 ;; esac
exit 0
"""

# Stub curl: logs argv and stdin, exits with $CURL_RC.
STUB_CURL = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_LOG"
cat >> "$STUB_STDIN"
exit "${CURL_RC:-0}"
"""


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("startup-sbom", STUB_SCANNER), ("curl", STUB_CURL)):
        stub = bin_dir / name
        stub.write_text(body)
        stub.chmod(0o755)
    out = tmp_path / "out"
    out.mkdir()
    return {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "OUT_DIR": str(out),
        "STUB_LOG": str(tmp_path / "calls.log"),
        "STUB_STDIN": str(tmp_path / "stdin.log"),
        "KEEP_RUNS": "5",
    }


def _sh(script: Path, *args: str, env: dict[str, str], **extra: str):
    return subprocess.run(
        ["sh", str(script), *args],
        env={**env, **extra},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _targets(tmp_path: Path, lines: list[str]) -> Path:
    path = tmp_path / "targets.txt"
    path.write_text("\n".join(lines) + "\n")
    return path


def _runs(subject: Path) -> list[str]:
    return sorted(p.name for p in subject.iterdir() if p.is_dir())


# --------------------------------------------------------------------------- scan.sh images
def test_images_are_scanned_by_digest_and_published(tmp_path: Path, env: dict[str, str]) -> None:
    targets = _targets(
        tmp_path,
        [
            "# comment",
            "",
            f"nginx docker.io/library/nginx@{D1}",
            f"team-api registry.example.com:5000/team/api:1.4@{D2}",
        ],
    )
    res = _sh(SCAN_SH, "images", str(targets), "--", "-f", "json", "-f", "cyclonedx", env=env)
    assert res.returncode == 0, res.stderr
    calls = Path(env["STUB_LOG"]).read_text().splitlines()
    assert len(calls) == 2
    assert calls[0].startswith(f"scan registry:docker.io/library/nginx@{D1} --no-live -o ")
    assert calls[0].endswith("-f json -f cyclonedx")

    out = Path(env["OUT_DIR"]) / "images"
    api = out / "team-api"
    assert (api / "project-name").read_text() == "registry.example.com:5000/team/api:1.4\n"
    assert (api / "project-version").read_text() == f"{D2}\n"
    latest = (api / "LATEST").read_text().strip()
    assert (api / latest / "sbom.cdx.json").is_file()
    # The scanner writes 0600; the uploaders read through the shared group.
    assert (api / latest / "sbom.cdx.json").stat().st_mode & 0o040
    assert not list(api.glob("*.partial"))


def test_a_failed_scan_is_skipped_and_fails_the_job(tmp_path: Path, env: dict[str, str]) -> None:
    targets = _targets(
        tmp_path, [f"bad registry.example.com/fail@{D1}", f"good registry.example.com/ok@{D2}"]
    )
    res = _sh(SCAN_SH, "images", str(targets), "--", env=env)
    assert res.returncode == 1
    assert "failed (exit 2)" in res.stderr
    out = Path(env["OUT_DIR"]) / "images"
    bad = out / "bad"
    assert not (bad / "LATEST").exists()
    assert _runs(bad) == []  # no partial run left behind
    assert (out / "good" / "LATEST").is_file()


def test_fail_on_exit_code_still_publishes(tmp_path: Path, env: dict[str, str]) -> None:
    targets = _targets(tmp_path, [f"gated registry.example.com/gate@{D3}"])
    res = _sh(SCAN_SH, "images", str(targets), "--", "--fail-on", "high", env=env)
    assert res.returncode == 0
    assert (Path(env["OUT_DIR"]) / "images" / "gated" / "LATEST").is_file()


@pytest.mark.parametrize(("keep", "expected"), [("3", 3), ("0", 8), ("junk", 8)])
def test_old_runs_are_pruned(tmp_path: Path, env: dict[str, str], keep: str, expected: int) -> None:
    subject = Path(env["OUT_DIR"]) / "images" / "app"
    for day in range(1, 8):
        (subject / f"2020010{day}T000000Z").mkdir(parents=True)
    (subject / "not-a-run").mkdir()  # never touched by pruning
    targets = _targets(tmp_path, [f"app registry.example.com/app@{D1}"])
    res = _sh(SCAN_SH, "images", str(targets), "--", env=env, KEEP_RUNS=keep)
    assert res.returncode == 0
    runs = [r for r in _runs(subject) if r != "not-a-run"]
    assert len(runs) == expected
    assert (subject / "not-a-run").is_dir()
    assert (subject / "LATEST").read_text().strip() == max(runs)


def test_empty_target_list_does_nothing(tmp_path: Path, env: dict[str, str]) -> None:
    res = _sh(SCAN_SH, "images", str(_targets(tmp_path, [])), "--", env=env)
    assert res.returncode == 0
    assert not Path(env["STUB_LOG"]).exists()


@pytest.mark.parametrize("args", [[], ["bogus"], ["images"]])
def test_usage_errors(env: dict[str, str], args: list[str]) -> None:
    res = _sh(SCAN_SH, *args, env=env)
    assert res.returncode != 0


# --------------------------------------------------------------------------- scan.sh node
def test_node_mode_scans_the_root_and_running_containers(
    tmp_path: Path, env: dict[str, str]
) -> None:
    host = tmp_path / "host"
    task = "/run/containerd/io.containerd.runtime.v2.task/k8s.io"
    for cid in ("abc123", "weird id;rm -rf"):
        (host / task.lstrip("/") / cid / "rootfs").mkdir(parents=True)
    (host / task.lstrip("/") / "no-rootfs").mkdir()
    proc = subprocess.Popen(
        ["sh", str(SCAN_SH), "node", "--", "--offline"],
        env={
            **env,
            "HOST_ROOT": str(host),
            "TASK_DIR": task,
            "NODE_NAME": "node-1",
            "INTERVAL": "3600",
        },
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    base = Path(env["OUT_DIR"]) / "nodes" / "node-1"
    expected = [
        base / "node" / "LATEST",
        base / "containers" / "abc123" / "LATEST",
        base / "containers" / "weird_id_rm_-rf" / "LATEST",
    ]
    try:
        deadline = time.monotonic() + 30
        while not all(p.is_file() for p in expected) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert all(p.is_file() for p in expected)
    finally:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=10)
    assert (base / "node" / "project-name").read_text() == "node/node-1\n"
    names = (base / "containers" / "weird_id_rm_-rf" / "project-name").read_text()
    assert names == "node/node-1/container/weird id;rm -rf\n"
    calls = Path(env["STUB_LOG"]).read_text().splitlines()
    assert calls[0].startswith(f"scan dir:{host} --no-live -o ")
    assert all(c.endswith("--offline") for c in calls)
    assert not (base / "containers" / "no-rootfs").exists()


# --------------------------------------------------------------------------- upload-dtrack.sh
def _published(env: dict[str, str], name: str, run: str, *, bom: bool = True) -> Path:
    subject = Path(env["OUT_DIR"]) / "images" / name
    (subject / run).mkdir(parents=True)
    if bom:
        (subject / run / "sbom.cdx.json").write_text("{}")
    (subject / "LATEST").write_text(run + "\n")
    (subject / "project-name").write_text(f"registry.example.com/{name}\n")
    (subject / "project-version").write_text(f"{D1}\n")
    return subject


def test_dtrack_upload_once_and_only_once(env: dict[str, str]) -> None:
    subject = _published(env, "app", "20260101T000000Z")
    dt = {"DT_URL": "https://dtrack.example.com/", "DT_API_KEY": "s3cr3t-key"}
    res = _sh(UPLOAD_SH, "once", env=env, **dt)
    assert res.returncode == 0, res.stderr
    call = Path(env["STUB_LOG"]).read_text()
    assert "https://dtrack.example.com/api/v1/bom" in call
    assert "projectName=registry.example.com/app" in call
    assert f"projectVersion={D1}" in call
    # The API key goes through stdin, never argv.
    assert "s3cr3t-key" not in call
    assert Path(env["STUB_STDIN"]).read_text() == "X-Api-Key: s3cr3t-key\n"
    assert (subject / "UPLOADED").read_text().strip() == "20260101T000000Z"

    Path(env["STUB_LOG"]).unlink()
    assert _sh(UPLOAD_SH, "once", env=env, **dt).returncode == 0
    assert not Path(env["STUB_LOG"]).exists()  # nothing new, nothing sent


def test_dtrack_failure_is_retried_next_time(env: dict[str, str]) -> None:
    subject = _published(env, "app", "20260101T000000Z")
    dt = {"DT_URL": "https://dtrack.example.com", "DT_API_KEY": "k"}
    res = _sh(UPLOAD_SH, "once", env=env, CURL_RC="22", **dt)
    assert res.returncode == 1
    assert not (subject / "UPLOADED").exists()
    assert _sh(UPLOAD_SH, "once", env=env, **dt).returncode == 0
    assert (subject / "UPLOADED").is_file()


def test_dtrack_skips_subjects_without_a_cyclonedx_file(env: dict[str, str]) -> None:
    _published(env, "nobom", "20260101T000000Z", bom=False)
    (Path(env["OUT_DIR"]) / "images" / "half-written").mkdir(parents=True)
    res = _sh(UPLOAD_SH, "once", env=env, DT_URL="https://d", DT_API_KEY="k")
    assert res.returncode == 0
    assert not Path(env["STUB_LOG"]).exists()


def test_dtrack_usage_error(env: dict[str, str]) -> None:
    assert _sh(UPLOAD_SH, "sideways", env=env).returncode == 2
