# Startup-SBOM on Jenkins

`Jenkinsfile` is a declarative pipeline with one `Startup-SBOM` stage. It runs the
published image as a Docker agent and records the SARIF results with the
[Warnings Next Generation](https://plugins.jenkins.io/warnings-ng/) plugin.

## Requirements

- Docker Pipeline plugin (for `agent { docker { ... } }`) and Docker on the agent.
- Warnings Next Generation plugin (`recordIssues` with the `sarif()` parser).

## Use it

Copy the `Startup-SBOM` stage into your pipeline after the stage that builds and
saves the image (`docker save -o image.tar app`), and set the environment values:

| Variable | Default | Meaning |
|---|---|---|
| `SSBOM_IMAGE` | `ghcr.io/morpheuslord/startup-sbom:2.1.0` | scanner image; pin by digest in production |
| `SSBOM_TARGET` | `docker-archive:image.tar` | any scan target |
| `SSBOM_FAIL_ON` | `high` | `none`, `low`, `medium`, `high`, `critical`, `attend`, `act` |
| `SSBOM_OUTPUT` | `startup-sbom-out` | report directory |

`reuseNode true` makes the Docker agent use the outer agent's workspace, so the
archive built earlier is visible to the scan.

## Results

- **Exit code 1** (a finding reached `SSBOM_FAIL_ON`) marks the build **UNSTABLE**;
  exit codes 2 and 3 fail it.
- The SARIF file shows up as a "Startup-SBOM" issues report with trend charts and
  per-severity counts; add `qualityGates` to `recordIssues` if you prefer Jenkins to
  apply the threshold.
- Every report is archived as a build artifact.
