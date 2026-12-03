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
| `csaf-vex` | `vex.csaf.json` | CSAF 2.0 document of category `csaf_vex` |
| `markdown` | `report.md` | GitHub-flavoured Markdown with Mermaid attack-chain diagrams |
| `html` | `report.html` | Self-contained, offline, interactive HTML report |
| `dot` | `attack-graph.dot` | Graphviz attack / blast-radius graph |
| `mermaid` | `attack-graph.mmd` | Mermaid attack / blast-radius graph |
| `pdf` | `report.pdf` | Typst-rendered PDF (optional extra `startup-sbom[pdf]`) |
| `defectdojo` | `findings.defectdojo.json` | DefectDojo *Generic Findings Import* ([DefectDojo](defectdojo.md)) |
| `ocsf` | `findings.ocsf.jsonl` | OCSF 1.10.0 Vulnerability Finding events, one per line ([SIEM / OCSF](siem-ocsf.md)) |
| `fixes` | `fixes/` (a directory) | Reviewable fix artifacts from the minimal fix plan: systemd drop-ins, an Ansible playbook or Dockerfile lines, and a README. Never applied; not available with `-o -`. See [Fix Artifacts](fix-artifacts.md) |

With `--profile ntia|cisa|bsi-tr-03183|cra`, the SBOMs are also checked against that minimum-elements list and `conformance.json` plus `conformance.md` are written; see [Compliance profiles](compliance.md).

Without `-o -`, a Rich console summary is printed as well (`report/console.py`); suppress it with `--quiet`. All files are written atomically. Two streams sit beside the report rather than in it: the `--journal` JSON-lines file of stages, raw operations and digests, and the live analyst's notes printed after the console summary — see [Live Scanning](live-scanning.md).

**CycloneDX** follows what Trivy, Syft/Grype and Dependency-Track consume: exactly one `operating-system` component with dependency edges to every package, purls as bom-refs, services as CycloneDX services with endpoints, and vulnerabilities carrying CVSS ratings, CWEs and EPSS/KEV properties. Threats and attack chains stay in the native report, linked through a `threat-model` external reference. The metadata carries `lifecycles` (`operations` for `host:` and live containers, `post-build` otherwise), the tool's name and version, a timestamp, a deterministic `serialNumber` and `version`. BSI TR-03183 component properties are set only where the scan proves them: `bsi:component:executable` for packages whose code was read as an executable or loaded library, and `bsi:component:filename` / `bsi:component:archive` for Go and Rust binaries; the reasons for the rest are in the [design note](design/enrich.md#c2-cyclonedx-metadata-completeness). With `--sbom IN.json` (or `startup-sbom enrich`) the CycloneDX SBOM is instead merged into a Syft, Trivy or SPDX SBOM you already have: see [Enrich an existing SBOM](enrich.md).

**SPDX** is deliberately a pure inventory — the OS, the container and every package with purl/CPE external refs and `CONTAINS`/`DEPENDS_ON` relationships — because services and threats have no SPDX 2.3 equivalent.

**SPDX 3.0.1** (`-f spdx3`) is a JSON-LD document built from the same inventory as the 2.3 output, so packages, purls, CPEs, suppliers and `dependsOn` edges agree between the two. It declares the `core`, `software`, `simpleLicensing` and `security` profiles:

* the SBOM type is `analyzed` for images, archives and directories, and `deployed` for `host:` and live containers;
* declared licences are `hasDeclaredLicense` relationships to `LicenseExpression`s; a string that is not a valid SPDX expression becomes a `LicenseRef-` mapped to the verbatim declared text;
* each vulnerability match is a `hasAssociatedVulnerability` relationship plus one VEX assessment (`affects`, `doesNotAffect`, `fixedIn` or `underInvestigationFor`) decided by the same conservative logic as OpenVEX, and CVSS v2/v3/v4, EPSS, CISA KEV and SSVC assessments when the scan has the data;
* a VEX status copied from the distribution's advisory is supplied by the distribution, not by Startup-SBOM.

Anything the scan did not observe is left out (absence means "no assertion" in SPDX 3); for example a CVSS entry without a base score, or EPSS without a percentile, is not written. Element IDs are IRIs under `https://github.com/morpheuslord/Startup-SBOM/spdx3/<os>-<uuid>#`, stable for a given scan. The tests validate every variant with the official [spdx3-validate](https://github.com/spdx/spdx3-validate) engine (JSON Schema and SHACL, using the spdx.org 3.0.1 files pinned in `tests/report/schemas/`) and load it with the official [spdx-python-model](https://github.com/spdx/spdx-python-model) bindings.

**SARIF** emits one rule per vulnerability id plus one rule per attack-chain and supply-chain finding kind. Results point at in-image paths relative to `ROOTFS` and carry a stable `primaryLocationLineHash` (the analysed filesystem is not part of the repository). GitHub's limits — 25 000 results/rules per run, 20 tags per rule, 1 000 locations per result — are respected.

**VEX** is conservative by design: "not observed on an execution path" is not proof of "not affected" (login shells, `dlopen`, files parsed by other processes are not fully visible to static analysis). Installed-only vulnerabilities are therefore `under_investigation`; the operator can opt in to `not_affected` with justification `vulnerable_code_not_in_execute_path` via `--vex-unreachable-not-affected`, but KEV-listed vulnerabilities never are. The CycloneDX VEX variant is an independent document whose `affects` refs are BOM-Links (`urn:cdx:<serial>/<version>#<bom-ref>`), which is what Trivy requires and what Dependency-Track ingests via `PUT /api/v1/vex`.

**CSAF VEX** (`-f csaf-vex`) is a CSAF 2.0 document of category `csaf_vex` with exactly the statuses of the OpenVEX output (`fixed`, `known_affected`, `known_not_affected`, `under_investigation`). The product tree holds one full product name per package with a matched vulnerability, identified by its purl, with a stable product id `CSAFPID-<hash of the package id>`; vulnerabilities carry the CVE (other ids under `ids`), a description note, CVSS v3 scores where known, a justification flag and an impact statement for every not-affected product, and a remediation (`vendor_fix`, `none_available` or `no_fix_planned`) for every affected one, as the profile requires. The publisher is `startup-sbom` with category `other`. A scan with no matched vulnerabilities produces a schema-valid document that names the analysed system and says so in a note. Tests validate the output against the official OASIS CSAF 2.0 JSON schema (pinned with the FIRST CVSS schemas it references).

Statuses that came from ingested VEX (`--vex`, vendor feeds; see [VEX ingest](vulnerabilities-and-threats.md#vex-ingest)) are carried into all three VEX outputs, with the statement's author and source in the impact or status note and its justification label where it gave one.

**DefectDojo** and **OCSF** describe each open vulnerability match as one finding whose id is the threat id (`threat-<sha(vuln|pkg)>`), so a finding keeps its identity across scans of the same input. DefectDojo additionally gets one finding per attack chain and per supply-chain finding; SSVC, KEV, reachability, threat and chain ids travel as tags. OCSF events are validated in the test suite against the official OCSF 1.10.0 schema.

With `--sign` (optional extra `startup-sbom[sign]`), every SBOM and VEX file (`cyclonedx`, `spdx`, `spdx3`, `openvex`, `cdx-vex`, `csaf-vex`) gets a keyless Sigstore bundle next to it, `<file>.sigstore.json`; see [Integration](integration.md#signing-and-attesting-sboms).

**Markdown** renders on GitHub, in PR comments and in Actions job summaries; Mermaid attack graphs render natively on GitHub. Every string from the scanned system is neutralised against Markdown/HTML injection, table pipes and `@`-mentions.

**HTML** is a single file that works offline: the stylesheet and script are inlined and authorised by SHA-256 hashes under a `default-src 'none'` Content-Security-Policy, so the page makes no network requests and injected markup could not execute even if escaping failed. Tables render server-side (readable without JavaScript); the script adds sorting, filtering and an interactive SVG attack-graph / blast-radius view.

**`dot` / `mermaid`** export the combined attack graph and supply-chain blast-radius graph: privilege states as nodes, attack steps as labelled edges, with surrogate node ids and escaped labels so names from the scanned system can never inject graph syntax. Only supply-chain nodes that lie on an edge are drawn (a blast-radius entry with no path and no service would be a free-floating node). Distinct packages that would share a label are told apart by their version — for Go modules also the binary they are embedded in, e.g. `stdlib go1.18 (mkcert)` — then by the shortest distinguishing part of their location, and finally by a `#n` ordinal. An empty graph (Mermaid or DOT) shows a single node saying *no attack chain or supply-chain path was found* instead of a blank box.

## What the reports show

The human-readable reports carry two items that come from the threat model and the scan mode:

* **Trigger column.** The threat tables of the console, Markdown and HTML reports have a *Trigger* column with each threat's strongest trigger — `kind subject (fired by)`, plus `+N` when there are more, e.g. `setuid /usr/bin/passwd (local user) +2` or `boot systemd:ssh.service (network)` — and `none` when nothing on the system runs the vulnerable code. See [Triggers](vulnerabilities-and-threats.md#triggers).
* **Analysis mode.** The coverage section starts with an *Analysis mode* line: `static`, or `chroot (sandboxed probes: loader, packages, systemd)` when [chroot mode](chroot-mode.md) ran.

## Native report schema 2.3

`metadata.schema_version` is `2.3`. Every field below is optional and additive; 2.2 reports still load.

| Field | Meaning |
|---|---|
| `identity` | Identity hints for joining the report to cloud or registry inventory, or `null` when the target gave none: `cloud_provider`, `instance_id`, `account_id`, `region`, `availability_zone`, `cloud_image_id`, `image_id`, `image_version`, `image_digest`, `image_reference`, `cloud_agents`, `credential_files` (presence only, never read) and `evidence` (in-image paths). Read from cloud-init state under `/var/lib/cloud`, `/run/cloud-init/instance-data.json` on live nodes, `/etc/image-id`, `IMAGE_ID` in os-release, `/etc/cloud/build.info`, and the image digest of container and image targets. |
| `attack_chains[].terminal_privilege` | `user`, `root`, `container_escape` or `host`: the strongest privilege the chain passes through. `null` only in older reports. |
| goal `cloud_credentials`, rule `R13` | New chains that continue from root to the machine's cloud credentials ([Attack chains](vulnerabilities-and-threats.md#attack-chains)). |
| `packages[].loaded_by` | `host:` only: who has the package's code mapped right now (service id, unit, or `process:<name>`); see [Runtime Evidence](runtime-evidence.md) |
| `packages[].evidence` | evidence ids about the package (the `loaded_in_memory` entry) |
| `evidence[].kind` value `loaded_in_memory` | a mapping seen in `/proc/<pid>/maps` of the live host |
| `supply_chain.findings[].kind` value `stale_library` | a process still runs code that was deleted or replaced on disk; `subject` is the service to restart |
| `metadata.coverage.live_processes` | `host:` only: how many processes' memory maps were read |
| `explanations.fixes[].services` | the service ids a hardening fix changes |
| `explanations.fixes[].directives` | the systemd `[Service]` lines that implement a hardening fix (e.g. `NoNewPrivileges=yes`) |
| `explanations.fixes[].version` | for upgrade fixes, the smallest version that fixes every threat it resolves |
| `vulnerabilities[].vex[]` | `VexClaim` objects: every VEX statement that matched the finding — `origin` (`user` or `vendor`), `author`, `source` (feed URL, or `file name (sha256:…)`), `status`, `justification`, `statement`, `action`, `product`, `timestamp`, `applied`, `note` |
| `vulnerabilities[].status_before_vex` | the matcher's status when a VEX statement changed it, else `null` |
| `metadata.coverage.vex_sources` | VEX documents and vendor feeds consulted (`user:<format>:<file>`, `vendor:redhat`, `vendor:suse`) |
| `inventory` | What [`startup-sbom rematch`](rematch.md) needs besides `os`, `container`, `identity`, `packages`, `services`, `binaries` and the inventory parts of `metadata.coverage`. `null` in reports written before 2.3, which cannot be re-matched. |
| `inventory.scan_id`, `inventory.started`, `inventory.tool_version` | the scan that read the target; a rematch keeps them, so you can tell a re-check from a fresh scan |
| `inventory.warnings`, `inventory.limitations`, `inventory.evidence` | the warnings, coverage limitations and evidence (e.g. `loaded_in_memory`) raised while reading the target; matching ones are recomputed |
| `inventory.supply_chain.findings` | provenance findings that need the target: repositories, signing keys, file integrity, unmanaged code, `stale_library` |
| `inventory.supply_chain.vendors` | `Package.id` → vendor, as attributed with the repository trust data of the target |
| `inventory.supply_chain.file_owners` | running file → owning `Package.id` |
| `inventory.supply_chain.paths` | in-image path → canonical path, only where symlinks made them differ |
| `inventory.supply_chain.stale_packages` | `stale_library` finding id → the packages whose replaced code it found running |
| `policy` | Result of `--policy` / `--exceptions` (`null` when neither was given): `verdict`, `reasons`, `rules[]` (`id`, `action`, `matched` and `accepted` finding ids), `accepted[]` (finding id, kind, vulnerability, package and the full exception), `expired[]`, `unused[]`, `evaluated_on`, and the path and SHA-256 of each file. See [Policy and exceptions](policy.md) |

Policies, exceptions and [diff](diff.md) key findings on the [stable identifiers](#stable-identifiers) below (`threat-…`, `chain-…`, `SC-…`).

The human reports show such a status as, for example, `not_affected (vendor VEX: Red Hat Product Security)`, or `affected (vendor VEX: … says not_affected; refused, CVE is in KEV)`.

The exchange contract built on these fields is in [cloudg exchange](design/cloudg-exchange.md). Instance and account ids are identifiers, not secrets, but treat reports from cloud hosts as inventory data when sharing them.

## Native report schema 2.2

Compared with 2.1, schema 2.2 added:

| Field | Meaning |
|---|---|
| `threats[].triggers[]` | `Trigger` objects: `kind` (`boot`, `socket`, `timer`, `path`, `dbus`, `cron`, `device`, `entrypoint`, `setuid`, `kernel`), `subject`, `fired_by`, `runs_as`, `via`, `detail`; empty when nothing activates the code |
| `metadata.coverage.analysis_mode` | `static` (default) or `chroot` |
| `metadata.coverage.runtime_probes` | the chroot-mode probes that ran (`loader`, `packages`, `systemd`) |
| `services[].activation` value `device` | the program is run by a udev rule on a matching device event |
| `services[].init_system` values `cron`, `udev` | scheduled jobs and udev rule programs ([Init Systems](init-systems.md#cron)) |

Libraries confirmed by the chroot-mode loader probe appear in `binaries[].libraries` with `via: "loader"`. As before, `startup-sbom schema` prints the exact JSON Schema.

## Stable identifiers

The ids in the native report are derived from content, not from scan order or time, so two scans of the same input give the same ids. That makes them safe keys for diffing two reports, suppressing a finding, or linking a finding to a ticket. Hashed ids (`<hash>` below) are the first 12 hex digits of a SHA-256 over the fields listed after the table.

| Object | Field | Format | Built from | Code |
|---|---|---|---|---|
| Package | `packages[].id` | the package's purl, e.g. `pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64&distro=debian-12` | name, version, arch and distro (`purls.package_purl`). A language package found at several locations gets a `file_path` qualifier (or `<purl>#<location>` if the purl cannot be rebuilt) | `pkgdb/*`, `langpkgs/__init__.py` `assign_ids` |
| Service | `services[].id` | `<init>:<name>`, e.g. `systemd:ssh.service`, `sysv:ssh`, `openrc:sshd`, `runit:<service>`, `s6:<service>`, `supervisord:<program>`, `inittab:<id>` (BusyBox: `inittab:<action>@<id>`, or `<action>-<n>` without an id), `udev:<program path>`, `cron:<file>` or `cron:<file>:<line>`, `systemd:dbus:<bus name>`, `container:entrypoint` | init system and unit or job name | `initsys/*` |
| Vulnerability | `vulnerabilities[].id` | the advisory's canonical id: the CVE when one is known, otherwise the source's id (OSV, distro or Arch advisory); other ids are in `aliases` | advisory data | `vulns/*` |
| Threat | `threats[].id` | `threat-<hash>` | one vulnerability in one package | `threat/reverse.py` `threat_id_for` |
| Attack step | `attack_chains[].steps[].id` | `step:<hash>` | the exploit step itself: rule, both states, and the threat id (else the service id, else nothing). The same step has the same id in every chain that uses it | `threat/chains.py` `step_id` |
| Attack chain | `attack_chains[].id` | `chain-<hash>` | the entry state and the exact path, step by step in order | `threat/chains.py` `_chain_id` |
| Supply-chain finding | `supply_chain.findings[].id` | `SC-<HASH>` (upper case) | finding kind (e.g. `third_party_repo`, `modified_file`) and its subject (package id, file path or `system`) | `supplychain/provenance.py` `finding_id` |
| Evidence | `evidence[].id` | `ev:<hash>` | the cited fact and where it came from | `explain/provenance.py` `evidence_id` |
| Derivation | `derivations[].id` | `dv:<hash>` | one rule firing; premise order does not matter | `explain/provenance.py` `derivation_id` |

The hashed fields, exactly as the code joins them (`\x1f` is the unit separator `U+001F`, `\0` a NUL byte):

```text
threat-  sha256("<vulnerability id>|<package id>")
step:    sha256("<rule>\x1f<from_state>\x1f<to_state>\x1f<threat id, else service id, else empty>")
chain-   sha256("<entry>|" + ";".join("<rule>:<from_state>><to_state>:<subject>" for each step))
SC-      upper(sha256("<kind>\0<subject>"))
ev:      sha256("<kind>\x1f<source>\x1f<locator or empty>\x1f<statement>")
dv:      sha256("\x1f".join([conclusion, rule, *sorted(set(premises))]))
```

Things to know when you key on these ids:

* `metadata.scan_id` is a random UUID per run and is **not** stable; use it only to tell runs apart.
* An id changes when its inputs change. A package upgrade changes the purl and therefore the threat ids for that package; a vulnerability whose canonical id changes (for example when a CVE is assigned to an advisory that had none) gets a new threat id; a chain that gains or loses a step is a different chain.
* The formats above are part of the public interface described in the [support policy](support.md): a change to how any of them is built is a breaking change.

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
| `1` | The `--fail-on` threshold was reached, a `fail` policy rule matched, or a risk exception is expired or invalid ([Policy](policy.md)); for `diff`, `--fail-on-new` was reached |
| `2` | Usage or target error |
| `3` | Internal error (re-run with `--debug` for the traceback) |

`--fail-on` accepts two kinds of threshold:

* **Severity** — `low`, `medium`, `high`, `critical`: exit 1 when any *active* vulnerability (status `affected`, `no_fix_available` or `under_investigation` — fixed and not-affected ones never trigger) reaches the level.
* **SSVC decision** — `attend` or `act`: exit 1 when any threat's SSVC decision is Act (or Attend, for `--fail-on attend`). This gates on *contextual* urgency rather than raw severity: a critical CVE in an unreachable package will not fail the build, while a medium one in a network-exposed root service may.

Findings covered by a valid risk exception (`--exceptions`) are left out of the gate but stay in every report.

Reports are always written before the policy gate is applied, so CI artefacts (and the SARIF upload in the [GitHub Action](integration.md)) survive a failing gate.
