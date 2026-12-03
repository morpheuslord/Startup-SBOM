# Draft starter issues

Eight scoped issues for new contributors, ready to paste into GitHub Issues. Each one
names the code to start from, what "done" means and how to test it. The maintainer files
them, applies the labels (all of them already exist in the repository) and pins a couple
of them in Discussions.

Every issue also implies the usual rules from
[CONTRIBUTING.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md):
tests in `tests/`, a CHANGELOG entry under **Unreleased** for user-visible changes, and
the security rules (read the target only through `RootFS`, never execute it).

---

## 1. Fix the documented `Derivation.id` format in `models.py`

**Labels:** `good first issue`, `documentation`

The comment on `Derivation.id` in `src/startup_sbom/models.py` says the id looks like
`dv:<rule>:<hash>`. The code that builds it,
`derivation_id()` in `src/startup_sbom/explain/provenance.py`, produces `dv:` followed by
12 hex digits of a SHA-256 over the conclusion, the rule and the sorted premises; the rule
name is not part of the visible id.

**Done when:**

- the comment in `models.py` matches the code (`"dv:" + sha256(conclusion|rule|sorted premises)[:12]`);
- a test in `tests/explain/` checks that `derivation_id()` returns `dv:` plus 12 lower-case
  hex digits and that premise order does not change it (if no such test exists yet).

---

## 2. Property tests for the version comparators

**Labels:** `good first issue`, `enhancement`

`src/startup_sbom/vulns/versions.py` has hand-written comparators for dpkg
(`dpkg_compare`), rpm (`rpm_compare`), alpm (`alpm_compare`) and apk (`apk_compare`).
`tests/vulns/test_versions.py` checks them against fixed tables, but nothing checks that
they behave like an ordering on arbitrary input. Hypothesis is already a test dependency
(see `tests/explain/test_attribution.py`).

**Done when** a new Hypothesis test, parametrized over the four package types and going
through the public `compare(ptype, a, b)`, checks for generated version strings:

- reflexivity: `compare(t, a, a) == 0`;
- antisymmetry: `compare(t, a, b) == -compare(t, b, a)`;
- transitivity on sorted triples;
- it never raises (the docstring promises this).

Use a strategy that produces realistic versions (digits, letters, `.`, `-`, `~`, `+`,
`:` epochs, `_` for apk) as well as junk. If a property fails, open a separate bug with the
counter-example rather than loosening the test.

---

## 3. Map Photon OS to its OSV ecosystem

**Labels:** `help wanted`, `enhancement`

`src/startup_sbom/vulns/versions.py` already knows that the OSV ecosystem `Photon OS`
uses rpm version ordering, and `src/startup_sbom/distro.py` recognises Photon
(`ID=photon`, `/etc/photon-release`). But `_ecosystems()` in `distro.py` has no branch for
it, so a Photon image gets no OS advisories, and `tests/test_distro.py` currently pins
that result to `[]`.

**Done when:**

- the exact ecosystem string is confirmed from OSV's published list
  (`https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt`, a host already on
  the allow-list) and from a real Photon advisory (for example whether it is
  `Photon OS:5.0` or `Photon OS:5`);
- `_ecosystems()` maps `photon` to it, and the `tests/test_distro.py` case is updated with
  cases for at least two Photon releases and a missing `VERSION_ID`;
- `Docs/vulnerabilities-and-threats.md` lists Photon among the covered distributions.

If OSV turns out not to publish usable Photon data, close the issue with a comment in
`distro.py` explaining why Photon maps to nothing.

---

## 4. Detect PHP Composer packages

**Labels:** `help wanted`, `enhancement`

Language packages are found by the scanners in `src/startup_sbom/langpkgs/` (Python, npm,
Java, Go, Rust), registered in `scan()` in `src/startup_sbom/langpkgs/__init__.py`. PHP
applications record their dependencies in `vendor/composer/installed.json`, which is plain
JSON, so a Composer scanner can follow `npm.py` closely.

**Done when:**

- a new `langpkgs/composer.py` finds `vendor/composer/installed.json` under the same kind
  of bounded walk roots `npm.py` uses, reads both the Composer 1 (list) and Composer 2
  (`{"packages": [...]}`) layouts, and builds `Package` records with a `pkg:composer/...`
  purl;
- `PackageType` in `models.py` gets a `COMPOSER` value and `LANGUAGE_ECOSYSTEMS` in
  `vulns/osv.py` maps it to OSV's `Packagist` ecosystem;
- tests in `tests/langpkgs/` built with `tests/fsbuilder.py` cover both layouts, an empty
  file, invalid JSON, a huge file, missing names or versions and non-UTF-8 bytes;
- `Docs/package-databases.md` lists Composer under "Language packages".

This adds an enum value to the native schema (an additive, minor schema change), so note
it in the CHANGELOG.

---

## 5. Add a dinit service analyzer

**Labels:** `help wanted`, `enhancement`

Startup-SBOM reads systemd, SysV, OpenRC, runit, s6, supervisord, inittab, cron and udev
(`src/startup_sbom/initsys/`). [dinit](https://github.com/davmac314/dinit), the init system
of Chimera Linux and an option on Artix, is not covered: its services in
`/etc/dinit.d/` are invisible to the scan.

**Done when:**

- `initsys/dinit.py` implements an `InitAnalyzer` (see `initsys/base.py` and the smaller
  analyzers such as `runit.py` or `s6.py`) that parses dinit service files (`type`,
  `command`, `depends-on`, `waits-for`, `run-as`) into `Service` records with ids
  `dinit:<name>`, and marks services reachable from the `boot` service as started at boot;
- `InitSystem` in `models.py` gets a `DINIT` value and the launcher table in
  `initsys/__init__.py` knows `dinit`;
- tests in `tests/initsys/` cover a normal tree, a missing `boot` service, dependency
  cycles, unknown keys, overlong lines and a service file that is a symlink out of the root;
- `Docs/init-systems.md` gets a dinit section.

Please comment on the issue with the parsing plan before writing the code.

---

## 6. CSV export of the threat table (`-f csv`)

**Labels:** `help wanted`, `enhancement`

People triage threats in spreadsheets. Output formats are registered in `FORMATS` in
`src/startup_sbom/report/writer.py`; a CSV renderer can follow the shape of the existing
renderers and needs only the standard library `csv` module.

**Done when:**

- `-f csv` writes `threats.csv` with one row per threat: from the `Threat` model the
  threat id, vulnerability id, package id, service ids, reachability, SSVC decision and
  risk score; from the matching `Vulnerability` the severity, EPSS, KEV flag and fixed
  version;
- every cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return is prefixed
  with `'`, so a crafted package name cannot run a spreadsheet formula (output escaping is
  security rule 6 in CONTRIBUTING.md);
- output is deterministic (same order as the native report) and tests in `tests/report/`
  cover an empty report, commas, quotes, newlines, non-ASCII text and the formula
  prefixes;
- `Docs/outputs.md` lists the new format.

---

## 7. Troubleshooting page in the docs

**Labels:** `good first issue`, `documentation`

New users mostly hit the same few situations: no vulnerability data because `--offline`
was used without `startup-sbom db update`, an OS with no advisory ecosystem (the report
shows "none (no advisory ecosystem)", see `src/startup_sbom/digest.py`), container engine
not found for `docker:` targets, permission errors on `host:` scans, and the meaning of the
exit codes.

**Done when** `Docs/troubleshooting.md` covers at least five such cases, each with the
message the user sees, why it happens and what to do; it is linked from `mkdocs.yml` and
`Docs/index.md`; and `uv run --only-group docs mkdocs build --strict` passes. Take the
messages from the code (`ctx.warn(...)` calls and `errors.py`), not from memory.

---

## 8. Describe id fields in the published JSON Schema

**Labels:** `good first issue`, `documentation`

`startup-sbom schema` prints the JSON Schema of the native report, but the id fields carry
no `description`: their formats live only in code comments in `src/startup_sbom/models.py`
and in [Outputs → Stable identifiers](../outputs.md#stable-identifiers).

**Done when:**

- the `id` fields of `Package`, `Service`, `Threat`, `AttackStep`, `AttackChain`,
  `SupplyChainFinding`, `Evidence` and `Derivation` use `Field(description=...)` with the
  format from the docs page;
- a test in `tests/report/` checks that `startup-sbom schema` contains those descriptions;
- the change is noted in the CHANGELOG (it changes the schema text, not its shape).
