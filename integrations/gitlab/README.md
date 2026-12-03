# Startup-SBOM on GitLab CI

`startup-sbom.gitlab-ci.yml` defines one job, `startup-sbom`, that runs in the
published container image and scans an image archive.

## Use it

1. Copy the file into your repository (for example `ci/startup-sbom.gitlab-ci.yml`).
2. Include it and point it at the archive an earlier job built:

   ```yaml
   include:
     - local: ci/startup-sbom.gitlab-ci.yml

   build-image:
     stage: build
     # ... docker build ...
     script:
       - docker save -o image.tar "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"
     artifacts:
       paths: [image.tar]

   startup-sbom:
     needs: [build-image]
     variables:
       SSBOM_TARGET: docker-archive:image.tar
       SSBOM_FAIL_ON: act
   ```

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `SSBOM_IMAGE` | `ghcr.io/morpheuslord/startup-sbom:2.1.0` | scanner image; pin by digest in production |
| `SSBOM_TARGET` | `docker-archive:image.tar` | any scan target (`tar:`, `oci-archive:`, `dir:`) |
| `SSBOM_FAIL_ON` | `high` | `none`, `low`, `medium`, `high`, `critical`, `attend`, `act` |
| `SSBOM_OUTPUT` | `startup-sbom-out` | report directory (kept as an artifact) |
| `SSBOM_EXTRA_ARGS` | empty | extra flags, split on whitespace (`--offline`, `--no-epss`, ...) |

## What you get

- `startup-sbom-out/` as a job artifact (`when: always`, so also after a failing
  gate): SARIF, CycloneDX, the native JSON and the DefectDojo import file.
- The CycloneDX SBOM as an `artifacts:reports:cyclonedx` report, which GitLab shows
  in the dependency list (GitLab Ultimate).
- A failed job when a finding reaches `SSBOM_FAIL_ON` (exit code 1) or the scan
  itself fails (2 or 3).

The vulnerability cache lives in `.startup-sbom-cache/` and is kept with GitLab's
cache between pipelines. The image runs as uid 65532; if your runner checks out the
project read-only for other users, set `user: "0"` in the job's `image:` block or
adjust the runner's `umask`.
