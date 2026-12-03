# Diff mode

`startup-sbom diff` compares two native reports and shows what a change did to the system: the
new path to root, the service that now starts at boot, the CVE that came in with a new package.
It is built for pull requests: scan the image on the default branch, scan it again on the PR,
and post the difference as one PR comment.

```console
$ startup-sbom diff main/report.json pr/report.json                  # Markdown on stdout
$ startup-sbom diff old.json new.json -f markdown -f json -o diff-out  # diff.md and diff.json
$ startup-sbom diff old.json new.json --fail-on-new high               # exit 1 on new high+ findings
```

Both inputs are `report.json` files written by `scan -f json` (schema 2.x).

## What is compared

| Section | Matched by | Shows |
|---|---|---|
| Attack chains | stable chain id (`chain-…`) | new and removed chains, with entry, goal, score, SSVC and steps |
| Services | service id | newly started automatically (boot, socket, timer, …), newly network-exposed, and the reverse |
| Vulnerabilities | vulnerability id + package identity | new and fixed active vulnerabilities |
| KEV | vulnerability id + package identity | matches that are newly listed in CISA KEV (new matches and existing ones that were added to KEV) |
| SSVC | vulnerability id + package identity | decisions that changed; escalations are bold |
| Hardening regressions | service id, binary path | a service now running as root, a sandboxing switch turned off (`NoNewPrivileges`, `PrivateTmp`, …), weaker `ProtectSystem`/`ProtectHome`, more capabilities, a higher exposure score; a container that became privileged, lost its read-only root, joined host namespaces or mounts an engine socket; new setuid, setgid or file-capability binaries |
| Provenance | finding kind + subject | new and resolved supply-chain findings (third-party repository, unsigned package, …); packages whose repository changed or that lost their signature |
| Packages | purl identity (type, namespace, name, `arch`) | added, removed and version-changed packages |

*Package identity* leaves out the version and the `distro` qualifier, so an upgrade shows as a
version change, not as a removal and an addition, and a CVE that survives an upgrade does not
show as both fixed and new.

Attack chains are compared by their stable id. A chain id includes the threats of its steps,
and a threat id includes the package version, so upgrading a package that keeps a chain alive
shows the chain as removed and new. That is what the id means: it is a different chain.

## Output

* `markdown`: GitHub-flavoured Markdown, most important sections first, with a summary table.
  It starts with the hidden marker `<!-- startup-sbom-diff -->` so a sticky PR comment can be
  found and updated. Each table shows at most 50 rows and the whole text stays under GitHub's
  comment limit; `diff.json` always has everything. Package lists are folded.
* `json`: the full diff (`"format": "startup-sbom-diff", "version": 1`).

Text from the scanned system is escaped the same way as in the Markdown report, so a hostile
package name cannot inject Markdown, HTML or `@mentions` into the PR comment.

## `--fail-on-new`

`--fail-on-new LEVEL` uses the same gate as `scan --fail-on` (see [Policy](policy.md)), applied
to what is new:

* `low`, `medium`, `high`, `critical`: a **new** active vulnerability at or above the severity;
* `attend`, `act`: a threat whose SSVC decision is new or was raised to that level.

Findings accepted by a risk exception in the new report do not count. Existing findings never
fail the diff; use `scan --fail-on` for that.

Exit codes: `0` ok, `1` the `--fail-on-new` level was reached, `2` a report could not be read.

## GitHub Action: baseline and PR comment

The action takes the baseline either from a file (`baseline-path`) or from an artifact uploaded
by a run on the default branch (`baseline-artifact`). With a baseline it adds `json` to the
formats, runs `diff`, writes `diff.md` and `diff.json` next to the other reports, appends the
Markdown to the job summary and, on `pull_request`, posts or updates one PR comment.

The comment is found by its hidden marker among the comments written by bots, then edited in
place, so a PR keeps one comment however many times it is pushed. If the token cannot comment
(a pull request from a fork gets a read-only token), the step prints a warning and the build
result does not change.

### Keeping a baseline

Scan the default branch and upload `report.json` as an artifact. Then scan pull requests with the
same action and point it at that artifact:

```yaml
name: image scan
on:
  push:
    branches: [main]
  pull_request:

permissions: {}

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read          # download the baseline artifact
      pull-requests: write   # sticky diff comment
      security-events: write # SARIF upload
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Build the image
        run: docker build -t app . && docker save app -o app.tar
      - id: scan
        uses: morpheuslord/Startup-SBOM@<full-commit-sha> # vX.Y.Z
        with:
          target: docker-archive:app.tar
          formats: sarif,json
          policy: startup-sbom.policy.yaml
          exceptions: .startup-sbom-exceptions.yaml
          baseline-artifact: ${{ github.event_name == 'pull_request' && 'startup-sbom-baseline' || '' }}
          fail-on-new: high
      - name: Keep the baseline
        if: github.event_name == 'push'
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: startup-sbom-baseline
          path: ${{ steps.scan.outputs.report-file }}
          retention-days: 30
```

Upload `report.json` itself (not the output directory) so it sits at the root of the artifact.
The action takes the newest unexpired artifact with that name whose run was on the default
branch. If none exists yet (the first PR, or the artifact expired) it prints a warning and skips
the diff; the scan still runs and still gates on `fail-on`.

Inputs for this feature: `baseline-path`, `baseline-artifact`, `fail-on-new` (default `none`),
`pr-comment` (default `true`) and `github-token` (default `github.token`). Outputs: `diff-file`
and `diff-exit-code`. The step fails when either the scan or the diff fails.

The token is only handed to the two steps that call the GitHub API (artifact download and the
comment), never to the scanner.
