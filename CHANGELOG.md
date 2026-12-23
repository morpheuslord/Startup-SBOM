# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) (PEP 440 spelling for
pre-releases, e.g. `2.1.0rc1`).

The release workflow copies the section whose heading matches the pushed tag
(`## [X.Y.Z]`) into the GitHub release notes.

## [Unreleased]

### Security

- Codacy CLI tooling (CI only, not shipped): patched copies of the transitive
  dependencies flagged since 2.1.1, all pinned through overrides in
  `.github/codacy/package.json`:
  - es-toolkit 1.54.0 (GHSA-mc5p-3gj7-h877, `compat` `template` compiles
    attacker-controlled options into executable source).
  - semver 5.7.3, 6.3.2 and 7.8.6 (GHSA-rfgr-cjwv-66j6, ReDoS in range parsing).
    This is the advisory Scorecard's Vulnerabilities check reported.
  - domutils 4.1.2 with htmlparser2 12.0.0 (GHSA-42h4-gpjh-8xhf and related
    advisories), parse5 8.1.1 (GHSA-wp8c-jm64-5g84) and postcss-selector-parser 7.2.1
    (GHSA-67xj-gfww-g738). These sit in the ESLint and Stylelint tool trees, which the
    codacy job never runs.

  `npm audit` reports 0 vulnerabilities, and OSV has no advisory for any of the 1,643
  locked packages.

## [2.1.1] - 2026-12-11

A patch release: a crash fix in the rpm reader found by fuzzing, the daily intel bundle
publishing again, a patched glob in the CI-only Codacy tooling, and a leaner CI test
matrix. No behaviour or output changes beyond the fix.

### Fixed

- The rpm reader no longer crashes on a corrupt header that stores file modes in a
  wider integer type than RPM's 16 bits; such modes are ignored and the paths are
  listed as files (found by fuzzing).
- The daily offline intel bundle publishes again. Its OCI `created` annotation was a bare
  date, which `oras` rejects; it is now an RFC 3339 UTC timestamp. Dated tags stay
  `:YYYY-MM-DD`.

### Changed

- CI runs the test suite in 5 jobs instead of 13: Linux on Python 3.14 (the only job
  measuring coverage) and 3.11, macOS and Windows on 3.14, and the experimental 3.15.
- The peak-RSS sampler test no longer fails on Windows when the status file is removed
  while the sampler is reading it.
- CI has a single `ci-ok` gate job that passes only when every blocking job succeeded,
  for branch protection to require. Release 2.1.0's pull request was merged without a
  CI run on its final commit, which cost the Scorecard CI-Tests check a point.

### Security

- Codacy CLI tooling (CI only, not shipped): every copy of glob is now 14.0.9
  (GHSA-c6wh-w8c3-cv3g, absolute `ignore` patterns bypassed when the root path contains
  braces). The five glob 7.2.3 copies under the ESLint, Stylelint and Stylus tool trees,
  which the codacy job never runs, are overridden too. `npm audit` reports 0
  vulnerabilities, and Scorecard's Vulnerabilities check has nothing left to report.

## [2.1.0] - 2026-12-03

A large feature release aimed at enterprise use: bring-your-own SBOMs, VEX ingest,
policy as code, diff and rematch for CI, registry and Kubernetes scanning, compliance
outputs, a public benchmark, and supply-chain trust signals for the tool itself. All
changes are backward compatible; the native report schema moves to 2.3 with only
optional, additive fields.

### Added

- **Enrich mode:** `startup-sbom enrich --sbom IN.json TARGET` (also `scan --sbom`)
  merges the scan's reachability, triggers, exposure, SSVC, attack chains, services,
  dependencies and vulnerabilities into an existing CycloneDX 1.4–1.7, SPDX 2.3 or
  SPDX 3.0.1 JSON SBOM, keeping every input component.
- **VEX ingest:** `--vex FILE` (repeatable) applies OpenVEX, CycloneDX VEX and CSAF 2.0
  VEX statements. `--vendor-vex/--no-vendor-vex` applies the Red Hat and SUSE CSAF VEX
  feeds (cached; refreshed by `db update`). Operator VEX overrides vendor VEX; a vendor
  `not_affected` on a KEV-listed CVE is refused with a warning.
- **Policy as code and exceptions:** `--policy startup-sbom.policy.yaml`,
  `startup-sbom policy check|fields`, and risk-acceptance exceptions (`--exceptions`)
  with expiry. Accepted findings stay in every report (SARIF suppressions, an "accepted
  risk" section) and are only left out of the gate. Rego equivalents in `policy/rego`.
- **Diff mode:** `startup-sbom diff OLD.json NEW.json` with `--fail-on-new`, and GitHub
  Action baseline inputs with a sticky PR comment.
- **Rematch and result cache:** `startup-sbom rematch REPORT.json` re-runs matching,
  enrichment, EOL, supply-chain reach, SSVC and attack chains on a stored report without
  the target (also with `--vex`, `--policy`, `--exceptions`, `--profile`); the result
  equals a fresh scan with the same intel. `scan --result-cache` reuses the stored
  inventory of an unchanged archive, image or registry image.
- **`registry:<ref>` scan target:** pulls images over the OCI distribution API without a
  container engine, honours `--platform`, verifies every blob's digest and size, and
  authenticates with anonymous tokens, `~/.docker/config.json` and Docker credential
  helpers.
- **Runtime evidence for `host:` scans:** `/proc/<pid>/maps` and `cgroup` add
  `loaded_in_memory` evidence (raises confidence only, never `not_affected`) and
  `stale_library` findings naming the service to restart when running code was deleted
  or replaced on disk.
- **`-f fixes`:** a directory of reviewable fix artifacts from the minimal fix plan
  (systemd hardening drop-ins, an Ansible playbook, Dockerfile suggestions). Nothing is
  applied.
- **New output formats:** `-f spdx3` (SPDX 3.0.1 JSON-LD with the Security profile),
  `-f csaf-vex` (CSAF 2.0 VEX), `-f defectdojo` (Generic Findings Import) and `-f ocsf`
  (OCSF 1.10.0 Vulnerability Finding, JSON Lines), each validated against the official
  schema or tooling.
- **Compliance profiles:** `--profile ntia|cisa|bsi-tr-03183|cra` writes
  `conformance.json` and `conformance.md`; `--profile-strict` exits 1 on an unmet MUST
  requirement a scan could meet. A non-blocking CI job cross-checks with sbomqs.
- **CycloneDX metadata:** `metadata.lifecycles` (post-build / operations) and BSI
  TR-03183 component properties where the scan proves them.
- **Identity hints and cloud chains:** an optional `identity` block (cloud-init instance
  and provider, image ids, container image digest; cloud agents and credential files by
  presence only), `attack_chains[].terminal_privilege`, and rule R13 "cloud credentials
  reachable". Existing chain ids are unchanged.
- **Integrations:** `startup-sbom upload dtrack` (Dependency-Track SBOM and VEX upload),
  Action inputs `attest`/`image`/`digest` to attest the SBOM to an image, `scan --sign`
  (optional `sign` extra) for keyless Sigstore bundles, and CI templates for GitLab,
  Jenkins and Azure DevOps in `integrations/`.
- **Corporate networks and air gaps:** `startup-sbom net hosts` prints the allow-list,
  `--ca-bundle` / `--system-trust` for TLS-inspecting proxies, `db update --osv/--eol`,
  `db export --bundle` / `db import`, and a daily signed offline intel bundle on GHCR.
- **Enterprise LLM routes:** AWS Bedrock, Azure OpenAI and Vertex AI providers
  (`ai-bedrock`, `ai-azure` extras) and `--ai-redact paths|packages|all`.
- **Kubernetes:** Helm chart `deploy/helm/startup-sbom` with a CronJob scanning images by
  digest and an optional read-only node DaemonSet.
- **Benchmark:** `bench/` compares Startup-SBOM with Trivy and Grype on 13 pinned images
  against package-database ground truth, refreshed by a monthly workflow.
- **Fuzzing:** Atheris harnesses for the ELF, rpmdb, text and tar parsers, run by
  ClusterFuzzLite on pull requests and daily.
- **Project trust signals:** OpenSSF Scorecard workflow and badge, OpenSSF Best Practices
  badge, support and stability policy, GOVERNANCE.md, MAINTAINERS.md and CODEOWNERS.
  Releases now attach the build provenance as `.provenance.sigstore.json` and
  `.intoto.jsonl`.

### Changed

- Native report schema 2.3 (additive): `inventory`, `identity`, `policy`,
  `vulnerabilities[].vex` / `status_before_vex`, `packages[].loaded_by` / `evidence`,
  `attack_chains[].terminal_privilege`, `metadata.coverage.vex_sources` /
  `live_processes`, and new fix fields. 2.2 reports still load.
- The HTTPS allow-list is one structured table (`startup-sbom net hosts`) and the
  SECURITY.md host list is generated from it. It gains the Red Hat and SUSE CSAF VEX
  paths; `registry:` and `upload dtrack` allow their user-given host for that one client.
- HTTP responses are size-capped while streaming.
- New runtime dependency: PyYAML.

### Fixed

- The installed `startup-sbom` command always exited 0, so `--fail-on` never failed a
  CI build. It now exits 1 when the gate is reached.
- Layered tar filesystems no longer crash on very deep member paths, on a file above a
  member's parent directory, or on a bare `.wh.` whiteout (found by fuzzing).
- Symlink loops no longer crash file-ownership indexing; `explain` warnings are no longer
  dropped; a report whose `metadata` is not an object no longer crashes the loader.

### Security

- Codacy CLI tooling: minimatch 11.0.10, fast-xml-parser 5.12.1, cross-spawn 7.1.2 and
  glob 14.0.7 (`npm audit` reports 0 vulnerabilities).
- `uv.lock` relocked for the 2.0.6 version bump, which had broken every CI job.

## [2.0.6] - 2026-11-15
Dependabot found security issues and merged them to main, updating version to make sure pip
also gets the updated version.

### Security
* Bumps opentelemetry-api from 1.45.1 to 1.45.2.
* Bumps dnspython from 2.9.0 to 2.9.2.

## [2.0.5] - 2026-11-05

Security release. The scanner's own code is unchanged; this release ships patched
dependencies and a patched publishing action.

### Security

- **joserfc 1.7.6** (was 1.7.5), pulled in through authlib by the `ai` and
  `agents-server` extras. Its compact-JWS size guard split the input before checking
  segment sizes, so an oversized token was copied in full before it was rejected
  (CVE-2026-119284).
- **pyasn1 0.6.5** (was 0.6.4), pulled in through google-auth by the `ai` and
  `agents-server` extras. Fixes four denial-of-service issues in the BER/DER decoder:
  hash collisions in schemaless decoding (CVE-2026-119194), quadratic processing of
  fragmented data (CVE-2026-119195), constructed bit string decoding (CVE-2026-119196)
  and quadratic binary REAL decoding (CVE-2026-119197).
- `uv.lock` carries these versions. Neither package is part of the base install or the
  container image; if you installed an extra with pip or `uv tool`, upgrade the
  dependencies as well as startup-sbom, for example with `uv tool upgrade startup-sbom`
  or `pip install -U --upgrade-strategy eager "startup-sbom[ai]"`.
- The release workflow publishes to PyPI with `pypa/gh-action-pypi-publish` v1.14.3.
  v1.14.2 and earlier bundled a trust store that still contained the compromised emSign
  root CAs (GHSA-5xjx-3w67-w9x9), which the action uses for Trusted Publishing and
  PEP 740 attestations. This is CI tooling only and is not shipped.
- The Codacy Analysis CLI used by the security workflow is patched to
  decode-uri-component 0.5.1 (quadratic decoding of malformed percent-encoded input)
  and minimatch 11.0.3 (glob pattern amplification, GHSA-g3hv-75wg-m249). minimatch
  has no patched 8.x, 9.x or 10.x release, so every copy from 7.0.0 up is lifted to
  11; the CLI's tool selection and results are unchanged. This is CI tooling only and
  is not shipped.

### Changed

- The README links Startup-SBOM's listing in the
  [CycloneDX Tool Center](https://cyclonedx.org/tool-center/#!td=startup_sbom).

## [2.0.4] - 2026-10-28

Security release. The scanner's own code is unchanged; this release ships patched
dependencies.

### Security

- **certifi 2026.10.23** (was 2026.7.22): drops the emSign root CAs whose intermediate
  CA keys were compromised (GHSA-6q48-6c7w-9gw2). certifi supplies the trust store for
  every HTTPS request the scanner makes, including vulnerability-database lookups, so
  this affects every install.
- **fastmcp-slim 4.1.4** (was 4.1.0) and **authlib 1.9.1** (was 1.8.0), used only by the
  `ai` and `agents-server` extras. The fastmcp-slim update fixes skipped authorization
  on direct calls to transformed components (GHSA-7xgj-8392-5q4r) and MCP client OAuth
  providers built without issuer binding, which could send the client secret to an
  attacker's authorization server (GHSA-vqqp-x5qm-5qp4). fastmcp-slim also no longer
  pulls in keyring and its helpers.
- The container image and `uv.lock` carry these versions. If you installed with pip or
  `uv tool`, upgrade the dependencies as well as startup-sbom, for example with
  `uv tool upgrade startup-sbom` or `pip install -U --upgrade-strategy eager startup-sbom`.
- The Codacy Analysis CLI used by the security workflow is patched to undici 6.29.1 and
  fast-uri 3.1.9. This is CI tooling only and is not shipped.

### Changed

- The GitHub Action uploads SARIF with `github/codeql-action/upload-sarif` v4.39.0.
- The container image is built with uv 0.13.5.
- Routine dependency updates: platformdirs 4.13.5, pydantic 2.14.1, filelock 4.2.1,
  virtualenv 21.14.13.

### Fixed

- **Fixed Codacy findings stayed open in code scanning.** The Codacy CLI leaves a tool
  out of its SARIF output once that tool has nothing to report, so code scanning never
  saw a new analysis for it and kept the old alerts open. The security workflow now
  uploads an empty result for each clean tool, which closes alerts that are fixed.

## [2.0.3] - 2026-10-18

GitHub Marketplace release.

### Changed

- **The GitHub Action is on the GitHub Marketplace** as *Startup-SBOM Scan*. Its
  description is shortened to fit the Marketplace's 125-character limit; the action's
  inputs, outputs and behaviour are unchanged.
- The container image is built with uv 0.13.1.

### Fixed

- **`uses: morpheuslord/Startup-SBOM@v2` did not resolve.** The README and docs showed
  `@v2`, but no `v2` tag existed. A `v2` tag now follows the latest 2.x release. For
  supply-chain safety, pinning to a full commit SHA is still recommended.

## [2.0.2] - 2026-10-13

Bug-fix release.

### Fixed

- **Live analyst stopped with an error.** With `--ai-live` (or the TUI's live analyst)
  on Claude Haiku 4.5, the analyst failed at the first stage with
  "`max_tokens` must be greater than `thinking.budget_tokens`". It no longer sets its
  own token limit, so the model can think as usual and the request is accepted.
  Spending is still capped by `--ai-budget`.
- **Release workflow failed when the release already existed.** If a GitHub release for
  the tag was already there (for example one made on the Releases page), the workflow
  stopped with an error. It now leaves that release as it is and finishes.
- **Container image rebuilt on every release run.** Re-running a release no longer
  rebuilds and re-pushes an image that is already published for that version.

## [2.0.1] - 2026-10-13

### Added

- Chroot mode (`startup-sbom scan --mode static|chroot|auto`, `ScanOptions.mode`): a new
  pipeline stage asks the target's own dynamic loader (`ld.so --list`),
  `systemctl --root=/ list-unit-files` and package manager (`dpkg-query`, `rpm -qa`,
  `apk info -v`, `pacman -Q`) to confirm the static results. They run only inside a
  bubblewrap sandbox: a new user namespace as `nobody`, all capabilities dropped,
  `no_new_privs`, every namespace unshared (no network), nested user namespaces disabled,
  the target root read-only, a cleared environment, resource limits, timeouts with
  process-group kill and streaming output caps, after a self-test proves the identity.
  Directory targets on a same-architecture Linux host only; `--mode chroot` warns and
  `--mode auto` silently stays static when the sandbox is unavailable. Probes confirm and
  never suppress: unit-state disagreements are recorded as evidence, package-inventory
  mismatches warned, and libraries the static resolver missed added with `via: "loader"`.
  When the scanner runs as root it starts bubblewrap as host `nobody`, so the sandbox
  never maps to host root. Static remains
  the default. See `Docs/chroot-mode.md`.
- Triggers: every threat lists what activates the vulnerable code (`boot`, `socket`,
  `timer`, `cron`, `path`, `dbus`, `device`, `entrypoint`, `setuid`, `kernel`), who can
  fire it (network, local user, system, device) and the identity it runs as; a threat
  with no trigger is installed code that nothing runs. Shown in a new *Trigger* column of
  the console, Markdown and HTML threat tables.
- Cron jobs (`/etc/crontab`, `/etc/cron.d`, `/var/spool/cron{,/crontabs}`,
  `/etc/cron.{hourly,daily,weekly,monthly}`; `@reboot` counts as boot) and udev rule
  programs (`RUN+=`, `RUN{program}`, `PROGRAM`, `IMPORT{program}` with
  `/etc` > `/run` > `/usr/lib` precedence) are analysed as services. They count as
  started automatically only when an automatically started service runs a cron or udev
  daemon.
- Rolling Debian derivatives (Kali, …) without an OSV.dev ecosystem are matched against
  Debian testing (`Debian:14`) advisories as a derivative fallback, with vendor suffixes
  such as `+kali1` removed conservatively and reduced confidence;
  `--no-derivative-fallback` turns it off.
- Live dashboard for `startup-sbom scan` (on by default on a terminal, `--live/--no-live`):
  stage checklist with durations and a one-line digest per stage, and a rolling pane of
  raw operations (HTTP requests, package databases read, ELF closures, sandboxed
  commands, …). `--journal FILE` writes every stage, operation, digest and analyst note
  as JSON lines. The library API gains an `activity` callback (`ActivityEvent`).
- Live analyst (`--ai-live`, `--ai-provider`, `--ai-model`, `--ai-budget`, default
  USD 0.10; `ai` extra): a cheap model comments on each stage as it finishes, streaming
  its thinking and commentary. It has no tools, sees only stage digests and recent
  operation lines as fenced untrusted data, is display-only and never changes the report.
- The TUI scan screen shows the live stage list with digests, the raw operations log and
  a live analyst panel; the analyst is switched on in the scan settings.
- Report schema 2.2: `Threat.triggers`, `Coverage.analysis_mode`,
  `Coverage.runtime_probes`, activation `device`, init systems `cron` and `udev`.
  Reports show an *Analysis mode* line under coverage.
- Documentation is mirrored to the GitHub wiki by `tools/docs_to_wiki.py` and the
  `wiki.yml` workflow; `Docs/` stays the source of truth, so edit there, not in the wiki.

### Changed

- The 1.x entry point's `--analysis-mode chroot` now maps to the sandboxed
  `--mode chroot` instead of falling back to static analysis.
- Library closures of setuid and capability binaries are computed, so threat reversal
  knows which libraries a local user can make run as root.
- `pydantic-ai`'s start-up banner is suppressed (`PYDANTIC_AI_NO_BANNER=1` unless already
  set), so it no longer breaks the live dashboard and the TUI.

### Fixed

- Threat reversal no longer advances the attacker state on wording alone: it advances
  only when the flaw grants control or is a privilege-escalation weakness *and* something
  runs the code with more privilege (a root service, a setuid-root/capability binary that
  ships or loads it through a recorded link edge, the kernel). Installed-only code keeps
  the attacker's own privileges, and non-root services with privilege-escalation CWEs
  stop at the service account unless a privileged path exists.
- CVSS impact gate: a confidentiality-only vector (`I:N/A:N`) never yields code execution
  or privilege gain (`--no-cvss-impact-gate` disables the gate).
- Rule R5 requires a recorded link edge from a setuid/capability binary to the vulnerable
  library (or the C library/loader package `libc6`/`glibc`/`musl` when no closure was
  recorded), instead of firing whenever any setuid binary existed. On one Kali report this
  removed every chain built from a confidentiality-only flaw in an installed-only pip
  package.
- Attack-graph export (`dot`, `mermaid`): supply-chain nodes without an edge are dropped,
  packages sharing a name are told apart (e.g. Go `stdlib go1.18 (mkcert)`), and an empty
  Mermaid graph says that no attack chain or supply-chain path was found.

### Security

- CI tooling: the Codacy CLI's npm dependencies override `argparse` to `^2.0.1`, which
  removes `sprintf-js` (Dependabot alert: `sprintf-js` ≤ 1.1.3 denial of service through
  unbounded precision, no patched version).

## [2.0.0] - 2026-10-12

A ground-up rewrite. Startup-SBOM is now a root-confined static analyser that
never executes, mounts or writes into the system it inspects. See
`Docs/Refactor Plan.md` for the complete audit-finding-to-fix ledger.

### Added

- New `startup-sbom` CLI (Typer): `scan`, `db update|status|clear`, `schema`, `version`,
  `tui`, `intel` and `ai`.
- Explicit target schemes: `dir:`, `host:`, `tar:`, `docker-archive:`, `oci-dir:`,
  `oci-archive:`, `docker:`, `podman:`, `nerdctl:` (an existing bare path is auto-detected).
- Output formats: native JSON (with a published JSON Schema), CycloneDX 1.5/1.6/1.7,
  SPDX 2.3, SARIF 2.1.0, OpenVEX, CycloneDX VEX, Markdown, self-contained HTML,
  Graphviz DOT and Mermaid attack graphs, written atomically into one output directory;
  PDF reports via Typst (`-f pdf`, `pdf` extra), PDF/A-3u + PDF/UA-1 by default with the
  JSON report attached.
- Package databases: dpkg (including distroless `status.d`), RPM (sqlite, Berkeley DB,
  NDB; pure Python), apk, alpm; exact, usr-merge-aware file ownership index.
- Init systems: systemd (search paths, drop-ins, masks, templates, sockets, boot graph,
  hardening exposure), SysV/LSB, OpenRC, runit, s6, supervisord, busybox inittab and
  container entrypoints.
- ELF loader emulation inside the root (DT_NEEDED, RUNPATH, `ld.so.cache`,
  `.note.dlopen`, `ld.so.preload`) linking services to the libraries they load.
- Vulnerabilities from OSV.dev matched by source package, full epoch version and exact
  distro ecosystem; Arch security tracker; optional NVD; EPSS and CISA KEV enrichment;
  end-of-life data; offline mode backed by a local cache (`startup-sbom db`).
- Threat reversal (pre/post-conditions, reachability, ATT&CK, SSVC, risk score),
  chained attack-path graph and supply-chain blast-radius analysis.
- Explainable results: exact additive risk explanations (baseline + contributions =
  total), SSVC decision traces with counterfactual flips, minimal fix plans that break
  every attack chain, and system-wide risk drivers, rendered as terminal charts and
  SVG in the console, HTML, Markdown and PDF outputs.
- Interactive terminal UI (`startup-sbom tui`, `tui` extra): target picker, scan
  settings, live scan progress with cancellation, and a results browser.
- Opt-in online intel prefetch (`--prefetch-intel`): vendor advisories, exploit and PoC
  references and articles for the highest-risk findings, through an SSRF-hardened
  fetcher; public exploitation evidence can only raise a threat's priority.
- AI analysis (`startup-sbom ai`, `ai` extra) on Anthropic, OpenAI, Google, Groq,
  Mistral, OpenRouter or Ollama, with cost ceilings, optional DuckDuckGo search and
  grounding checks that flag claims the report does not support; served over MCP and
  as A2A / ACP agent endpoints (`agents-server` extra).
- `--fail-on` gate with documented exit codes (0 ok, 1 threshold reached,
  2 usage/target error, 3 internal error).
- Distribution: PyPI package (`uvx startup-sbom`), multi-arch non-root container image
  `ghcr.io/morpheuslord/startup-sbom`, composite GitHub Action with SARIF upload, and
  pre-commit hooks (`startup-sbom`, `startup-sbom-offline`).
- Supply-chain hardening of the project itself: `uv.lock`, SHA-pinned actions, zizmor,
  CodeQL, Codacy, Dependabot (uv, actions, docker, pre-commit, npm), PyPI Trusted Publishing with
  PEP 740 attestations, GitHub build-provenance attestations, image SBOM/provenance,
  and a CycloneDX SBOM of the tool's own dependencies attached to each release.
- Documentation site (MkDocs Material) at https://morpheuslord.github.io/Startup-SBOM/.

### Changed

- Packaging migrated to `uv` with the `uv_build` backend and a `src/` layout;
  Python 3.11+ is required (3.10 is end-of-life).
- CycloneDX output rebuilt on `cyclonedx-python-lib`: spec-compliant purls with distro,
  arch and epoch qualifiers, unique bom-refs, OS component, dependency graph,
  services and vulnerabilities.
- Output ordering is canonical, so repeated scans produce identical reports.
- Reports are written owner-only (0600), since they describe a system's weaknesses.
- `dir:` targets on a Windows host warn that NTFS cannot store POSIX permission bits, so
  executable, setuid and capability findings are incomplete; scan an archive instead.

### Removed

- "chroot" mode, all use of `sudo`, `chroot`, bind mounts and `systemd-analyze` inside the
  target. Boot timing is now read from a user-supplied file (`--boot-timing`).
- Extraction of container exports to disk; archives are read in place through a
  read-only virtual filesystem.
- NVD keyword search and the `rpm` shim that read the host's RPM database.
- `requirements.txt`; dependencies are declared in `pyproject.toml` and locked in `uv.lock`.

### Security

- Fixed arbitrary directory deletion via an unvalidated `--docker` reference (C-1).
- Fixed host filesystem modification by the old chroot mode (C-2) and execution of
  untrusted target binaries as root (C-3).
- Target symlinks can no longer resolve to host files; FIFOs, devices and oversized files
  are refused (C-4).
- Vulnerability lookup failures are reported as coverage gaps instead of a silent
  "0 CVEs" (C-5).
- Untrusted archives are no longer extracted (H-1); container environment values are
  never written to disk (H-2); untrusted strings are escaped in every output (H-12, M-1).

## [release-1] - 2026-03-29

Initial public release (`main.py` + `sbom_manager/`): dpkg/rpm startup-service mapping,
NVD lookups, CycloneDX output and service flowcharts. Archived at DOI
[10.5281/zenodo.19307312](https://doi.org/10.5281/zenodo.19307312).

[2.0.4]: https://github.com/morpheuslord/Startup-SBOM/compare/v2.0.3...v2.0.4
[2.0.3]: https://github.com/morpheuslord/Startup-SBOM/compare/v2.0.2...v2.0.3
[2.0.2]: https://github.com/morpheuslord/Startup-SBOM/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/morpheuslord/Startup-SBOM/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/morpheuslord/Startup-SBOM/compare/release-1...v2.0.0
[release-1]: https://github.com/morpheuslord/Startup-SBOM/tree/release-1
