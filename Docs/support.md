# Support and Stability

This page says what you can rely on between Startup-SBOM releases, how changes that break
that are handled, and how long each release line gets fixes. How to report a vulnerability
is in [SECURITY.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md).

## Versioning

Startup-SBOM follows [Semantic Versioning](https://semver.org/) for its public interface:

* **Patch** (`2.1.x`): bug fixes, security fixes, dependency updates.
* **Minor** (`2.x.0`): new features, new output formats, new report fields. Existing
  behaviour keeps working.
* **Major** (`x.0.0`): the only place where breaking changes happen.

## The public interface

A change is **breaking** when it changes or removes any of these in a way that makes a
script, pipeline or program that worked before fail or silently behave differently:

| Interface | What is covered |
|---|---|
| CLI | Command names, option names and their meaning, target schemes (`dir:`, `tar:`, `docker-archive:`, ...), `-f` format names. |
| Exit codes | `0` success, `1` `--fail-on` threshold reached, `2` usage or target error, `3` internal error ([Outputs](outputs.md#exit-codes-and-policy-gates)). |
| Native JSON report | The schema printed by `startup-sbom schema`, versioned by `metadata.schema_version` (see below). |
| Stable identifiers | The id formats listed in [Outputs → Stable identifiers](outputs.md#stable-identifiers): the same input gives the same ids. |
| Output file names | The default names written to `-o/--output` (`report.json`, `sbom.cdx.json`, `sbom.spdx.json`, `results.sarif`, `vex.openvex.json`, `vex.cdx.json`, `report.md`, `report.html`, `attack-graph.dot`, `attack-graph.mmd`, `report.pdf`). |
| Python API | `startup_sbom.scan()`, `startup_sbom.ScanOptions` (fields and defaults) and the `startup_sbom.models` report classes. |
| GitHub Action | Inputs and outputs of `action.yml` ([Integration](integration.md#github-action)). |

These are **not** part of the stable interface and may change in any release:

* modules and functions not listed above (everything else under `startup_sbom.*`);
* the layout and wording of the console, Markdown, HTML and PDF reports, and log messages;
* scores, likelihoods, SSVC decisions and match results, which improve as rules and
  vulnerability data improve;
* CycloneDX, SPDX, SARIF and VEX output beyond what their own specifications guarantee
  (they stay valid against the spec versions we document).

Dropping a Python version that has reached its upstream end of life is not treated as a
breaking change; it is announced in `CHANGELOG.md` one minor release ahead.

## Deprecation

Before something in the public interface is removed or changed incompatibly:

1. It is announced under **Deprecated** in
   [CHANGELOG.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/CHANGELOG.md) at
   least one minor release before the major release that removes it.
2. Using it prints a warning at run time (a CLI warning on stderr, or a Python
   `DeprecationWarning` for the library API) that names the replacement.
3. It is removed only in the next major release.

## Native report schema

`metadata.schema_version` (currently `2.2`) is a `major.minor` version, separate from the
tool's version:

* A **minor** schema bump is additive: new optional fields, new objects, new enum values.
  Existing fields keep their name, type and meaning. Consumers should ignore fields they
  do not know.
* A **major** schema bump removes or changes fields, and only ships with a major tool
  release.
* Every schema change is listed in `CHANGELOG.md` and in [Outputs](outputs.md).

If you validate reports, pin the schema you validate against: save the output of
`startup-sbom schema` for the version you tested with, and check
`metadata.schema_version` before trusting a report.

## Supported versions and security fixes

| Release line | Fixes |
|---|---|
| Latest minor of the current major (now 2.1.x) | All bug and security fixes, as patch releases. |
| Previous minor of the current major | Security fixes only, for **90 days** after the next minor is released. |
| Older 2.x minors | None. Upgrade to the latest 2.x release. |
| 1.x (`main.py`, `sbom_manager/`) | None. Known critical issues; do not run it. |

When a new major ships, the last minor of the previous major gets security fixes for
90 days as well. Fixes for vulnerabilities in dependencies follow the same windows.
Security releases are listed under **Security** in `CHANGELOG.md`, with the CVE or GHSA id.
