# Outputs

Every output format renders from the same canonicalised `Report` model ([Architecture](architecture.md)), so SBOMs, SARIF, VEX documents and human reports always agree on severity, reachability and identifiers. Formats are selected with repeatable `-f/--format` flags; `-o DIR` chooses the output directory (default `./startup-sbom-out`) and `-o -` streams exactly one format to stdout (including binary PDF). The renderer code lives in `src/startup_sbom/report/`.

## Formats

| `--format` | Default file | Contents |
|---|---|---|
| `json` | `report.json` | The complete native report, validating against the versioned JSON Schema printed by `startup-sbom schema` |
| `cyclonedx` | `sbom.cdx.json` | CycloneDX 1.5 / 1.6 (default) / 1.7 (`--cdx-spec`), built with cyclonedx-python-lib |
| `spdx` | `sbom.spdx.json` | SPDX 2.3 JSON document |
| `spdx3` | `sbom.spdx3.json` | SPDX 3.0.1 JSON-LD with the Software, SimpleLicensing and Security profiles (vulnerabilities, CVSS/EPSS/KEV/SSVC, VEX) |
| `sarif` | `results.sarif` | SARIF 2.1.0 for GitHub code scanning and other SARIF viewers |
| `openvex` | `vex.openvex.json` | OpenVEX 0.2.0 |
| `cdx-vex` | `vex.cdx.json` | Standalone CycloneDX VEX with BOM-Links |
| `markdown` | `report.md` | GitHub-flavoured Markdown with Mermaid attack-chain diagrams |
| `html` | `report.html` | Self-contained, offline, interactive HTML report |
| `dot` | `attack-graph.dot` | Graphviz attack / blast-radius graph |
| `mermaid` | `attack-graph.mmd` | Mermaid attack / blast-radius graph |
| `pdf` | `report.pdf` | Typst-rendered PDF (optional extra `startup-sbom[pdf]`) |

With `--profile ntia|cisa|bsi-tr-03183|cra`, the SBOMs are also checked against that minimum-elements list and `conformance.json` plus `conformance.md` are written; see [Compliance profiles](compliance.md).

Without `-o -`, a Rich console summary is printed as well (`report/console.py`); suppress it with `--quiet`. All files are written atomically. Two streams sit beside the report rather than in it: the `--journal` JSON-lines file of stages, raw operations and digests, and the live analyst's notes printed after the console summary — see [Live Scanning](live-scanning.md).

**CycloneDX** follows what Trivy, Syft/Grype and Dependency-Track consume: exactly one `operating-system` component with dependency edges to every package, purls as bom-refs, services as CycloneDX services with endpoints, and vulnerabilities carrying CVSS ratings, CWEs and EPSS/KEV properties. Threats and attack chains stay in the native report, linked through a `threat-model` external reference.

**SPDX** is deliberately a pure inventory — the OS, the container and every package with purl/CPE external refs and `CONTAINS`/`DEPENDS_ON` relationships — because services and threats have no SPDX 2.3 equivalent.

**SPDX 3.0.1** (`-f spdx3`) is a JSON-LD document built from the same inventory as the 2.3 output, so packages, purls, CPEs, suppliers and `dependsOn` edges agree between the two. It declares the `core`, `software`, `simpleLicensing` and `security` profiles:

* the SBOM type is `analyzed` for images, archives and directories, and `deployed` for `host:` and live containers;
* declared licences are `hasDeclaredLicense` relationships to `LicenseExpression`s; a string that is not a valid SPDX expression becomes a `LicenseRef-` mapped to the verbatim declared text;
* each vulnerability match is a `hasAssociatedVulnerability` relationship plus one VEX assessment (`affects`, `doesNotAffect`, `fixedIn` or `underInvestigationFor`) decided by the same conservative logic as OpenVEX, and CVSS v2/v3/v4, EPSS, CISA KEV and SSVC assessments when the scan has the data;
* a VEX status copied from the distribution's advisory is supplied by the distribution, not by Startup-SBOM.

Anything the scan did not observe is left out (absence means "no assertion" in SPDX 3); for example a CVSS entry without a base score, or EPSS without a percentile, is not written. Element IDs are IRIs under `https://github.com/morpheuslord/Startup-SBOM/spdx3/<os>-<uuid>#`, stable for a given scan. The tests validate every variant with the official [spdx3-validate](https://github.com/spdx/spdx3-validate) engine (JSON Schema and SHACL, using the spdx.org 3.0.1 files pinned in `tests/report/schemas/`) and load it with the official [spdx-python-model](https://github.com/spdx/spdx-python-model) bindings.

**SARIF** emits one rule per vulnerability id plus one rule per attack-chain and supply-chain finding kind. Results point at in-image paths relative to `ROOTFS` and carry a stable `primaryLocationLineHash` (the analysed filesystem is not part of the repository). GitHub's limits — 25 000 results/rules per run, 20 tags per rule, 1 000 locations per result — are respected.

**VEX** is conservative by design: "not observed on an execution path" is not proof of "not affected" (login shells, `dlopen`, files parsed by other processes are not fully visible to static analysis). Installed-only vulnerabilities are therefore `under_investigation`; the operator can opt in to `not_affected` with justification `vulnerable_code_not_in_execute_path` via `--vex-unreachable-not-affected`, but KEV-listed vulnerabilities never are. The CycloneDX VEX variant is an independent document whose `affects` refs are BOM-Links (`urn:cdx:<serial>/<version>#<bom-ref>`), which is what Trivy requires and what Dependency-Track ingests via `PUT /api/v1/vex`.

**Markdown** renders on GitHub, in PR comments and in Actions job summaries; Mermaid attack graphs render natively on GitHub. Every string from the scanned system is neutralised against Markdown/HTML injection, table pipes and `@`-mentions.

**HTML** is a single file that works offline: the stylesheet and script are inlined and authorised by SHA-256 hashes under a `default-src 'none'` Content-Security-Policy, so the page makes no network requests and injected markup could not execute even if escaping failed. Tables render server-side (readable without JavaScript); the script adds sorting, filtering and an interactive SVG attack-graph / blast-radius view.

**`dot` / `mermaid`** export the combined attack graph and supply-chain blast-radius graph: privilege states as nodes, attack steps as labelled edges, with surrogate node ids and escaped labels so names from the scanned system can never inject graph syntax. Only supply-chain nodes that lie on an edge are drawn (a blast-radius entry with no path and no service would be a free-floating node). Distinct packages that would share a label are told apart by their version — for Go modules also the binary they are embedded in, e.g. `stdlib go1.18 (mkcert)` — then by the shortest distinguishing part of their location, and finally by a `#n` ordinal. An empty graph (Mermaid or DOT) shows a single node saying *no attack chain or supply-chain path was found* instead of a blank box.

## What the reports show

The human-readable reports carry two items that come from the threat model and the scan mode:

* **Trigger column.** The threat tables of the console, Markdown and HTML reports have a *Trigger* column with each threat's strongest trigger — `kind subject (fired by)`, plus `+N` when there are more, e.g. `setuid /usr/bin/passwd (local user) +2` or `boot systemd:ssh.service (network)` — and `none` when nothing on the system runs the vulnerable code. See [Triggers](vulnerabilities-and-threats.md#triggers).
* **Analysis mode.** The coverage section starts with an *Analysis mode* line: `static`, or `chroot (sandboxed probes: loader, packages, systemd)` when [chroot mode](chroot-mode.md) ran.

## Native report schema 2.2

`metadata.schema_version` is `2.2`. Compared with 2.1 it adds:

| Field | Meaning |
|---|---|
| `threats[].triggers[]` | `Trigger` objects: `kind` (`boot`, `socket`, `timer`, `path`, `dbus`, `cron`, `device`, `entrypoint`, `setuid`, `kernel`), `subject`, `fired_by`, `runs_as`, `via`, `detail`; empty when nothing activates the code |
| `metadata.coverage.analysis_mode` | `static` (default) or `chroot` |
| `metadata.coverage.runtime_probes` | the chroot-mode probes that ran (`loader`, `packages`, `systemd`) |
| `services[].activation` value `device` | the program is run by a udev rule on a matching device event |
| `services[].init_system` values `cron`, `udev` | scheduled jobs and udev rule programs ([Init Systems](init-systems.md#cron)) |

Libraries confirmed by the chroot-mode loader probe appear in `binaries[].libraries` with `via: "loader"`. As before, `startup-sbom schema` prints the exact JSON Schema.

## PDF

The PDF renderer (`report/pdf/`, optional extra `startup-sbom[pdf]`) converts the report into a sanitised JSON view model and lays it out with bundled Typst templates that never interpret data as markup. Compilation uses the `typst` Python package, falling back to the official Typst CLI; neither backend downloads anything, and the template directory is the compile root so Typst `read()` cannot reach scan output or host files.

Three profiles exist (`PdfOptions.profile`):

| Profile | Standards |
|---|---|
| `archival` (default) | PDF/A-3u **and** tagged PDF/UA-1 — A-3u is what permits embedding the data attachments |
| `accessible` | tagged PDF/UA-1 only |
| `plain` | no standards profile |

By default the complete `report.json` — and the AI assessment, when present — are embedded in the PDF as file attachments, so the human document carries its own machine-readable data. Bytes are deterministic for a given report. If the strict profiles refuse glyphs the bundled fonts lack (e.g. CJK names in CVE credits), rendering retries once as a plain PDF.

## Exit codes and policy gates

Exit codes are stable and designed for CI:

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | The `--fail-on` threshold was reached |
| `2` | Usage or target error |
| `3` | Internal error (re-run with `--debug` for the traceback) |

`--fail-on` accepts two kinds of threshold:

* **Severity** — `low`, `medium`, `high`, `critical`: exit 1 when any *active* vulnerability (status `affected`, `no_fix_available` or `under_investigation` — fixed and not-affected ones never trigger) reaches the level.
* **SSVC decision** — `attend` or `act`: exit 1 when any threat's SSVC decision is Act (or Attend, for `--fail-on attend`). This gates on *contextual* urgency rather than raw severity: a critical CVE in an unreachable package will not fail the build, while a medium one in a network-exposed root service may.

Reports are always written before the policy gate is applied, so CI artefacts (and the SARIF upload in the [GitHub Action](integration.md)) survive a failing gate.
