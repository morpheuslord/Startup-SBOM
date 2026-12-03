# CI templates

The repository's [`integrations/`](https://github.com/morpheuslord/Startup-SBOM/tree/main/integrations)
directory has ready-to-copy pipeline definitions for CI systems other than GitHub
Actions (GitHub users take the [composite action](integration.md#github-action)).
Each runs the published container image against an image archive an earlier step
produced, keeps every report even when the gate trips, and has its own README.

| CI system | File | Gate | Findings view |
|---|---|---|---|
| GitLab CI | `integrations/gitlab/startup-sbom.gitlab-ci.yml` | job fails at `SSBOM_FAIL_ON` | CycloneDX in GitLab's dependency list; all reports as artifacts |
| Jenkins | `integrations/jenkins/Jenkinsfile` | build UNSTABLE at `SSBOM_FAIL_ON` | SARIF through the Warnings Next Generation plugin |
| Azure DevOps | `integrations/azure-devops/azure-pipelines.yml` | scan step fails at `failOn` | SARIF as `CodeAnalysisLogs` (Scans tab) or Advanced Security |

## GitLab CI

```yaml
include:
  - local: ci/startup-sbom.gitlab-ci.yml

startup-sbom:
  needs: [build-image]          # a job that ran `docker save -o image.tar ...`
  variables:
    SSBOM_TARGET: docker-archive:image.tar
    SSBOM_FAIL_ON: act
```

The job overrides the image's entrypoint (the CLI itself), caches the vulnerability
data between pipelines, and also writes the DefectDojo import file.

## Jenkins

Copy the `Startup-SBOM` stage into your declarative pipeline. It needs the Docker
Pipeline and Warnings Next Generation plugins. Exit code 1 marks the build UNSTABLE;
2 and 3 fail it; the SARIF is recorded and the reports archived in every case.

## Azure DevOps

A container job in the scanner image. Azure expects a container without an
`ENTRYPOINT` whose user can add users, so the container resource sets
`options: --entrypoint "" --user 0:0`. `results.sarif` is published as the
`CodeAnalysisLogs` artifact read by the "SARIF SAST Scans Tab" extension; an
`AdvancedSecurity-Publish@1` step is included, commented out, for GitHub Advanced
Security for Azure DevOps.

## Tested

`tests/integrations/` reads the scan command out of each template, fills in the CI
variables and runs it against a small root filesystem, so the templates cannot drift
away from the CLI. The templates were not run on live GitLab, Jenkins or Azure
DevOps instances; the image's fit for an Azure container job (`bash`, `groupadd`,
`useradd` with the options above) was checked locally with Docker.
