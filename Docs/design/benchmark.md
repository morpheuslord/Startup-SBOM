# Design note: public, reproducible benchmark (E1)

Status: built. The published numbers are on [the benchmark page](../benchmark.md).

## Goal

Show, with numbers anyone can rerun, how Startup-SBOM compares with Trivy and Grype on
common base and application images: how many installed packages each tool finds, how
many vulnerability matches it raises, how much of that Startup-SBOM's triage leaves for a
human, whether it misses known-exploited CVEs the others catch, and what it costs in time
and memory. Report the results as they come out, including where Startup-SBOM is behind.

## Choices made

| Open choice in the brief | Decision | Why |
|---|---|---|
| `bench/` folder or separate repo | `bench/` in this repository | The harness reuses Startup-SBOM's own report model, KEV parser and HTTP cache, and each result is tied to the commit that produced it. |
| How to pin images | Tag plus multi-arch index digest in `bench/pins.json`, pulled as `linux/amd64` | The tag says what it is, the digest makes it reproducible. `python -m bench pin` re-resolves the digests; the monthly run does this first so every month measures current images, and the pull request records the new digests. |
| How to pin the scanners | Official images by version tag and digest (`aquasec/trivy`, `anchore/grype`) | Same binaries everywhere; bumping a version is a deliberate edit (`pin --tools` re-resolves the digests of the tags in the file, it never changes the tags). Startup-SBOM is the checked-out commit, recorded in the results. |
| Ground truth | The image's own package DB read with the distro's own tool in a throwaway container | Independent of all three scanners. See below for distroless. |
| Charts | Text bars in the generated tables | No new docs dependency or chart plugin; the page stays plain Markdown that renders on GitHub too. |
| How results reach the docs site | The monthly workflow opens a pull request; merging it lets `ci.yml` deploy the page | Every published number is reviewed, and the committed page and the deployed page never disagree (a direct Pages deploy would be overwritten by the next push to `main`). |
| False-positive labels | A seeded sample per tool written to `fp-labels.csv`; a human fills in `label` | Automatic FP detection would be circular. The page publishes an FP rate only once labels exist. |

## Layout

```
bench/
  pins.json        images and scanner images, pinned
  config.py        Pins / ImageSpec / ToolImage, digest refresh
  docker.py        the docker CLI calls (pull, save, run, measured run)
  measure.py       runtime and peak-memory measurement
  groundtruth.py   dpkg / distroless / rpm / apk probes
  scanners.py      Startup-SBOM, Trivy and Grype runners and output parsers
  metrics.py       the pure metric core (unit tested in tests/bench)
  labels.py        the false-positive labelling sheet
  results.py       result models and bench/results/<date>/ files
  render.py        Docs/benchmark.md
  runner.py        the orchestration
  results/<date>/  summary.json, images/<name>.json, fp-labels.csv, notes.md
```

Commands (from the repository root, with `uv sync` done):

```
python -m bench pin                       # today's digests for every tag in pins.json
python -m bench run --work-dir /big/disk  # all images; -i NAME to pick some
python -m bench render                    # Docs/benchmark.md from the latest results
```

The work directory holds the `docker save` archives (deleted after each image unless
`--keep-archives`), each tool's raw output and logs under `out/<image>/`, and the three
tools' caches. Only the computed results go into the repository.

## Procedure per image

1. `docker pull --platform linux/amd64 <ref>@<digest>` and `docker save` it to one archive.
2. Read the ground truth (below).
3. Scan the same archive with each tool:
   - **Trivy**: `image --input <archive> --scanners vuln --list-all-pkgs --skip-db-update
     --skip-java-db-update --offline-scan --format json`, network off.
   - **Grype**: `docker-archive:<archive> -o json -o cyclonedx-json`, DB auto-update off,
     network off. Grype's JSON lists only matched packages, so packages come from the
     CycloneDX SBOM of the same run.
   - **Startup-SBOM**: `scan docker-archive:<archive> -f json` twice: online first (the
     *cold* run, which queries OSV.dev and fills the cache), then `--offline` on that
     cache (the measured run, whose report is used).
4. Compare and write `images/<name>.json`.

Before the first image, each tool refreshes its data once (Trivy DB and Java DB, Grype
DB, Startup-SBOM's KEV and EPSS; Startup-SBOM's cache is emptied first so the first cold
run is really cold). That is not timed. The tools then run on the same day against those
snapshots, which `summary.json` records: Trivy's DB `UpdatedAt`, Grype's DB build time
and source, Startup-SBOM's KEV catalog version and EPSS date, and the host, Docker version
and commit.

Every tool runs with its defaults apart from the flags above, which only switch off
network access and features outside the comparison (Trivy's secret scanner).

## Ground truth

| Package DB | Command | Notes |
|---|---|---|
| dpkg | `dpkg-query -W -f '${Package}\t${Version}\t${db:Status-Abbrev}'` in the image | Only entries in the installed state (`?i?`). |
| distroless (`status.d`) | Helper Debian image mounts the target read-only (`--mount type=image`, Docker 28+), joins the stanzas into a status file and runs `dpkg-query --admindir` | Distroless ships no dpkg, and its stanzas have no `Status:` line because every entry is installed; the helper adds `install ok installed` to each. |
| rpm | `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}'` in the image | `gpg-pubkey` entries are imported signing keys, not software, so they are left out; tools that report them show one *not in DB* package. |
| apk | `apk info -v` in the image | Split as `name-version-rN`. |

Probes run with `--network none` and are removed afterwards. **This executes the target
image.** That is acceptable for a benchmark harness that only runs official images, and it
is the reason the harness lives outside `src/startup_sbom`: Startup-SBOM itself still never
executes target content, and `SECURITY.md`, `net.py` and the allowed subprocess list are
unchanged by this work.

## Metrics

All of these are computed in `bench/metrics.py` from plain sets and tested in
`tests/bench`.

- **Packages found vs ground truth.** OS packages only (`deb`, `rpm`, `apk`, `alpm`),
  compared by name. *Exact* means same name and same version (a zero epoch is dropped on
  both sides). *Other version*, *missing* (in the DB, not reported) and *not in DB*
  (reported, not in the DB) are counted separately. Recall = exact / DB packages;
  precision = exact / reported. Up to 25 missing or mismatched names are kept so the
  page can say *which* packages a tool missed.
- **Language packages** (Python, npm, Go, Java, Rust) are counted per tool. There is no
  package-DB truth for them, so they are not scored.
- **Raw CVE matches.** Every (package, vulnerability) pair a tool reports by default.
  For Startup-SBOM that is every vulnerability not marked `fixed` or `not_affected` (the
  same filter its threat engine uses). Trivy and Grype are taken as they report.
- **Vulnerability identity.** A match counts as the CVE ids it names (its id, aliases,
  Grype's related vulnerabilities, `DEBIAN-CVE-*` style ids). A match that names no CVE
  (`GHSA-*`, an `ALAS-*` without related CVEs) counts under its own id. *CVEs* in the
  tables are distinct identities.
- **Overlap.** Per image: union, identities every tool reported, identities only one tool
  reported, and each pair's intersection.
- **Actionable findings.** Distinct identities with at least one Startup-SBOM threat at
  SSVC *Act* or *Attend* (the same set as `--fail-on attend`), with the threats' split by
  reachability.
- **KEV recall.** Against one catalog for all tools: the CISA KEV copy Startup-SBOM cached
  for the run. Reference = KEV CVEs that Trivy or Grype reported; recall = the share of
  those Startup-SBOM also reported. Missed CVEs are listed by name, because the brief's
  rule is "every KEV CVE another tool *correctly* finds" and the other tool's match can be
  wrong; the labelling sheet settles that.
- **False positives.** `fp-labels.csv` holds up to five distinct findings per tool per
  image, drawn with the run date as seed, with the tools that reported the same CVE. A
  labeller sets `label` to `tp`, `fp` or `unsure`, adds a `reason` and their name, and
  re-renders. FP rate = fp / (tp + fp). Re-running the same date never overwrites
  existing rows.
- **Runtime.** Containers: Docker's `StartedAt` to `FinishedAt` of the scan container.
  Startup-SBOM: wall clock around the process. Both include process start-up.
- **Peak memory.** The scanner process's `VmHWM` (the kernel's resident-set high-water
  mark) read from `/proc` every 50 ms, the same way for all three tools; for a container
  the process is the container's PID 1. `wait4`'s `ru_maxrss` is not used because it
  survives `exec` and would report the harness's own memory for Startup-SBOM, and a
  cgroup's `memory.peak` is not used because it charges page cache to whichever container
  first read a file, which depends on run order.

## Known limits

- One platform (`linux/amd64`), one run per month, one machine per run: runtimes are
  indicative, not a performance study.
- Peak memory can miss an allocation made in the last 50 ms of a run.
- The cold Startup-SBOM run depends on OSV.dev latency, and images later in the run reuse
  OSV answers for packages they share with earlier ones (as a user's cache would).
- KEV recall can only count what Trivy or Grype found; it says nothing about KEV CVEs all
  three miss.
- Ground truth covers the OS package DB only.

## Publishing

`.github/workflows/bench.yml` runs on the 2nd of each month (and on demand, optionally for
a subset of images). The `run` job re-pins the digests, runs the benchmark and renders the
page, all with read-only permissions. The `publish` job (canonical repository only,
`contents: write` and `pull-requests: write`) commits `bench/pins.json`, the new
`bench/results/<date>/` and `Docs/benchmark.md` to a `bench/results-<date>-<run>` branch
and opens a pull request. The maintainer reviews it, can add `notes.md` and labels, and
merges; `ci.yml` then deploys the docs. The repository setting *Allow GitHub Actions to
create and approve pull requests* must be on for the pull request step.
