# CI templates

Ready-to-copy pipeline definitions that run Startup-SBOM from its published
container image (`ghcr.io/morpheuslord/startup-sbom`). GitHub Actions users take the
composite action in the repository root instead (see `Docs/integration.md`).

| CI system | Template | What it does |
|---|---|---|
| GitLab CI | [gitlab/](gitlab/) | scan job, every report kept as an artifact, CycloneDX fed to GitLab's dependency list, `--fail-on` gate |
| Jenkins | [jenkins/](jenkins/) | declarative stage in a Docker agent, SARIF recorded by Warnings Next Generation, gate marks the build UNSTABLE |
| Azure DevOps | [azure-devops/](azure-devops/) | container job, SARIF published as `CodeAnalysisLogs` for the Scans tab (or Advanced Security) |

All three:

- pin the image to a release; pin it by digest (`...@sha256:...`) in production;
- scan an image archive an earlier step produced (`docker save -o image.tar app`), so
  the Docker socket is never needed;
- keep the reports even when the gate trips, and treat exit code `1` as "findings
  reached the threshold" and `2`/`3` as real errors.

The scan command of each template is exercised by `tests/integrations/`, which fills
in the CI variables and runs it against a small root filesystem.
