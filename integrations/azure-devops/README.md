# Startup-SBOM on Azure DevOps

`azure-pipelines.yml` runs the scan as a **container job** in the published image and
publishes the SARIF results.

## Use it

1. Copy the file into your repository, or merge its `resources` and job into your
   existing pipeline after the job that builds and saves the image
   (`docker save -o image.tar app`, published as a pipeline artifact).
2. Uncomment the `download` step (or point `SSBOM_TARGET` at wherever the archive
   is) and choose the `failOn` parameter when you queue the run.

## Why the container options

Azure container jobs expect an image without `ENTRYPOINT` whose user may run
`groupadd`/`useradd`. The scanner image has the CLI as its entrypoint and runs as an
unprivileged user, so the resource sets `options: --entrypoint "" --user 0:0`. The
agent then creates its own user and runs the steps as that user. The scan itself only
reads the archive.

## Results

- `results.sarif` is published as the build artifact **CodeAnalysisLogs**. Install
  the "SARIF SAST Scans Tab" extension to see the findings on the run's **Scans** tab.
- With GitHub Advanced Security for Azure DevOps, uncomment the
  `AdvancedSecurity-Publish@1` step to send the SARIF to Advanced Security.
- All reports are published as the artifact `startup-sbom`, also when the gate fails.
- Exit code 1 (a finding reached `failOn`) fails the scan step; the publish steps
  still run (`succeededOrFailed()`).
