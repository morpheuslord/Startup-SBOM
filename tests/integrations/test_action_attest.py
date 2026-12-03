"""action.yml: the SBOM attestation inputs and the actions/attest step."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]


def _yaml(path: Path) -> Any:
    yaml = pytest.importorskip("yaml")
    return yaml.safe_load(path.read_text())


# --------------------------------------------------------------------------- action.yml
DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("formats", "image", "digest", "code"),
    [
        ("sarif,cyclonedx,json", "ghcr.io/o/app", DIGEST, 0),
        ("sarif, cyclonedx", "ghcr.io/o/app", DIGEST, 0),
        ("cyclonedx", "localhost:5000/app", DIGEST, 0),
        ("sarif,json", "ghcr.io/o/app", DIGEST, 2),
        ("cyclonedx-x", "ghcr.io/o/app", DIGEST, 2),
        ("cyclonedx", "ghcr.io/o/app", "sha256:abc", 2),
        ("cyclonedx", "ghcr.io/o/app", "SHA256:" + "A" * 64, 2),
        ("cyclonedx", "ghcr.io/o/app", "", 2),
        ("cyclonedx", "ghcr.io/o/app@" + DIGEST, DIGEST, 2),
        ("cyclonedx", "", DIGEST, 2),
        ("cyclonedx", "ghcr.io/o/app;touch /tmp/x", DIGEST, 2),
        ("cyclonedx", "$(id)", DIGEST, 2),
    ],
)
def test_action_attest_inputs_are_checked(formats: str, image: str, digest: str, code: int) -> None:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash not available")
    action = _yaml(REPO / "action.yml")
    step = next(s for s in action["runs"]["steps"] if s.get("name") == "Check attestation inputs")
    env = {**os.environ, "SS_FORMATS": formats, "SS_IMAGE": image, "SS_DIGEST": digest}
    proc = subprocess.run([bash, "-c", step["run"]], env=env, capture_output=True, check=False)
    assert proc.returncode == code, proc.stdout


def test_action_attests_with_the_pinned_attest_action() -> None:
    action = _yaml(REPO / "action.yml")
    assert {"attest", "image", "digest"} <= set(action["inputs"])
    assert action["inputs"]["attest"]["default"] == "false"
    steps = action["runs"]["steps"]
    names = [s.get("name") for s in steps]
    attest = steps[names.index("Attest the SBOM to the image")]
    release = (REPO / ".github/workflows/release.yml").read_text()
    pin = attest["uses"]
    assert pin.startswith("actions/attest@")
    assert pin in release  # same SHA pin as the release workflow
    assert attest["with"]["push-to-registry"] is True
    assert attest["with"]["sbom-path"] == "${{ steps.scan.outputs.sbom-file }}"
    # attested before the fail-on exit code is applied, so a failing gate still attests
    assert names.index("Attest the SBOM to the image") < names.index("Apply the scanner exit code")
    assert names.index("Check attestation inputs") < names.index("Run startup-sbom")
