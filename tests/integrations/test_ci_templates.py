"""CI templates in integrations/.

The scan command of every template is pulled out of the file, its CI variables are
filled with test values, and it is run against a tiny rootfs, so a template can't
drift away from the real CLI.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from startup_sbom import cli

REPO = Path(__file__).resolve().parents[2]
INTEGRATIONS = REPO / "integrations"
GITLAB = INTEGRATIONS / "gitlab" / "startup-sbom.gitlab-ci.yml"
JENKINS = INTEGRATIONS / "jenkins" / "Jenkinsfile"
AZURE = INTEGRATIONS / "azure-devops" / "azure-pipelines.yml"
# Offline test flags appended to every template command (no network in tests).
OFFLINE = ["--sources", "none", "--no-epss", "--no-kev", "--no-eol", "--no-language-packages"]
runner = CliRunner()


def _yaml(path: Path) -> Any:
    yaml = pytest.importorskip("yaml")
    return yaml.safe_load(path.read_text())


def _command(text: str) -> str:
    """The one `startup-sbom scan ...` command line of a template (folded lines joined)."""
    flat = re.sub(r"\s*\n\s*", " ", text)
    found = re.findall(
        r"startup-sbom scan [^'\n]*?(?=$|'\s*\)|\s*[\]\n]|\s+-\s|\s+displayName)", flat
    )
    assert len(found) == 1, found
    return found[0]


def _expand(command: str, values: dict[str, str]) -> list[str]:
    """Fill $VAR, ${VAR}, $(VAR) and ${{ parameters.x }} like the CI would."""
    command = re.sub(r"\$\{\{\s*parameters\.(\w+)\s*\}\}", lambda m: values[m.group(1)], command)

    def var(m: re.Match[str]) -> str:
        return values[next(g for g in m.groups() if g)]

    command = re.sub(r"\$\((\w+)\)|\$\{(\w+)\}|\$(\w+)", var, command)
    return shlex.split(command)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "root"
    (r / "etc").mkdir(parents=True)
    (r / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n')
    return r


def _run(argv: list[str]) -> Any:
    assert argv[0] == "startup-sbom"
    return runner.invoke(cli.app, [*argv[1:], *OFFLINE, "--quiet"])


# --------------------------------------------------------------------------- layout
@pytest.mark.parametrize("path", [GITLAB, JENKINS, AZURE])
def test_every_template_has_a_readme_and_a_pinned_image(path: Path) -> None:
    assert (path.parent / "README.md").is_file()
    images = re.findall(r"ghcr\.io/morpheuslord/startup-sbom:([\w.@:-]+)", path.read_text())
    assert images
    assert all(re.fullmatch(r"\d+\.\d+\.\d+", tag) for tag in images), images  # never :latest


def test_index_readme_links_every_template() -> None:
    index = (INTEGRATIONS / "README.md").read_text()
    for sub in ("gitlab", "jenkins", "azure-devops"):
        assert f"({sub}/" in index


# --------------------------------------------------------------------------- GitLab
def test_gitlab_template_runs(root: Path, tmp_path: Path) -> None:
    doc = _yaml(GITLAB)
    job = doc["startup-sbom"]
    assert job["image"]["entrypoint"] == [""]
    assert job["artifacts"]["when"] == "always"
    assert job["artifacts"]["reports"]["cyclonedx"] == "$SSBOM_OUTPUT/sbom.cdx.json"
    (script,) = job["script"]
    out = tmp_path / "gl-out"
    values = dict(doc["variables"], SSBOM_TARGET=f"dir:{root}", SSBOM_OUTPUT=str(out))
    argv = _expand(script, values)
    result = _run(argv)
    assert result.exit_code == 0, result.output
    for name in ("results.sarif", "sbom.cdx.json", "report.json", "findings.defectdojo.json"):
        assert (out / name).is_file(), name


def test_gitlab_template_gate_fails_the_job(root: Path, tmp_path: Path) -> None:
    doc = _yaml(GITLAB)
    (script,) = doc["startup-sbom"]["script"]
    values = dict(doc["variables"], SSBOM_TARGET="dir:/does/not/exist", SSBOM_OUTPUT=str(tmp_path))
    result = _run(_expand(script, values))
    assert result.exit_code != 0  # a bad target fails the job instead of passing silently


# --------------------------------------------------------------------------- Jenkins
def test_jenkins_template_runs(root: Path, tmp_path: Path) -> None:
    text = JENKINS.read_text()
    env = dict(re.findall(r"^\s*(SSBOM_\w+)\s*=\s*'([^']*)'", text, re.MULTILINE))
    assert env["SSBOM_OUTPUT"] == "startup-sbom-out"
    assert "sarif(" in text
    assert 'pattern: "${SSBOM_OUTPUT}/results.sarif"' in text
    assert "unstable(" in text  # exit code 1 => UNSTABLE, not FAILURE
    out = tmp_path / "jk-out"
    argv = _expand(_command(text), env | {"SSBOM_TARGET": f"dir:{root}", "SSBOM_OUTPUT": str(out)})
    result = _run(argv)
    assert result.exit_code == 0, result.output
    assert (out / "results.sarif").is_file()


# --------------------------------------------------------------------------- Azure DevOps
def test_azure_template_runs(root: Path, tmp_path: Path) -> None:
    doc = _yaml(AZURE)
    (container,) = doc["resources"]["containers"]
    assert '--entrypoint ""' in container["options"]
    job = doc["jobs"][0]
    assert job["container"] == container["container"]
    steps = job["steps"]
    sarif = next(s for s in steps if s.get("inputs", {}).get("ArtifactName") == "CodeAnalysisLogs")
    assert sarif["inputs"]["PathtoPublish"] == "$(SSBOM_OUTPUT)/results.sarif"
    assert sarif["condition"] == "succeededOrFailed()"
    script = next(s["script"] for s in steps if "script" in s)
    out = tmp_path / "az-out"
    params = {p["name"]: p["default"] for p in doc["parameters"]}
    values = params | {"SSBOM_TARGET": f"dir:{root}", "SSBOM_OUTPUT": str(out)}
    result = _run(_expand(script, values))
    assert result.exit_code == 0, result.output
    assert (out / "results.sarif").is_file()
