# Design note: runtime evidence (D2) and fix artifacts (D3)

Status: implemented. This note records the choices made and why. User documentation: [Runtime Evidence](../runtime-evidence.md) and [Fix Artifacts](../fix-artifacts.md).

## D2: runtime evidence in `host:` mode

### Where the code lives

* `sources/host.py` already held the live-host helpers (`/proc/net`, `systemd-analyze blame`). `ProcReader` joins them: it reads `/proc/<pid>/{maps,cgroup,comm}` and the `ns/mnt` links and returns a `ProcSnapshot`. It takes a `proc_root`, like `live_listeners`, so tests point it at a fake tree.
* `runtime.py` holds `RuntimeEvidence`, which applies a snapshot to a report. It reuses `FileOwnerIndex` (the symlink-aware ownership index, so `/lib/...` from dpkg matches `/usr/lib/...` in `maps`), the `RootFS` (root-confined `stat` for the inode check), `Provenance` (content-addressed evidence ids) and `supplychain.provenance.finding_id`.
* `pipeline.py` runs it as its own stage, *Observing code loaded on the live host*, after supply-chain analysis and before threat reversal. It runs only when the acquired target is the live host (`AcquiredTarget.live_host`), the same switch live boot timing uses. No other target can reach it.

### Choices

| Question | Choice | Why |
|---|---|---|
| Which mappings count | executable (`x`) file-backed mappings with an inode | code is what matters; data files, fonts and locale archives would only add noise |
| How to attribute a mapping | package database owner first, then report binaries/libraries | the same attribution the rest of the scan uses; unowned files (memfd, JIT, build trees) are ignored |
| How evidence is attached | `EvidenceKind.LOADED_IN_MEMORY`, one entry per package; `Package.loaded_by` (who) and `Package.evidence` (ids) | additive schema; `loaded_by` lets the explain layer match the threat's own services without parsing statements |
| How confidence is raised | the reachability "execution path" fact is set to high confidence (and its statement says so) when one of the threat's services maps the package, or the threat has no service | confidence is weakest-link; raising the weak fact is the only honest way to raise it. A different process mapping the library is cited but does not raise the path |
| Chain steps | an evidence line `loaded in memory on the live host: …` and the evidence id in the step's derivation premises | visible in every chain view; filtered out again when the step's own evidence is turned into facts, so re-running explain is idempotent |
| Absence of evidence | never used | not loaded now is not "never loaded"; VEX and scores ignore absence |
| Stale detection | `(deleted)` marker, or inode in `maps` differs from `stat` of the path | package managers install a new file and rename it over the old one, giving a new inode. Device numbers are not compared: btrfs reports different ones in `maps` and `stat` for the same file |
| What a stale finding is | `SupplyChainFinding` of kind `stale_library`, one per unit (or per process without a unit) | it already flows to SARIF, Markdown, HTML, the console and the AI tools; one per unit is what an operator acts on |
| Severity | high when the unit listens on the network or the package has an open vulnerability, otherwise medium | the patch is installed but not in effect, so the exposure is what matters |
| Unit from cgroup | cgroup v2 line first, then v1 `name=systemd`; innermost `.service`, else innermost `.scope`; validated with the systemd unit-name grammar | handles user services under `user@UID.service`, sessions and hybrid hierarchies; a crafted cgroup path cannot inject a name |
| Containers | processes in another mount namespace are counted and skipped | their paths are not ours, so comparing inodes would be wrong |
| No root | `PermissionError` on `maps` is counted and recorded as a coverage limitation | the brief asks to degrade gracefully; the count tells the reader how much was missed |
| `FileStat.inode` | new optional field, filled only by `DirectoryRootFS` | archives have no meaningful inodes; the live host is always a directory root |

### Not done

* Comparing the running *version* with the package database: `maps` has no version, and process start time against package install time is too unreliable across package managers. The inode check covers the upgrade case it would have caught.
* Processes hidden by `hidepid=` cannot be counted, so they are not in the limitation.

## D3: fix artifacts (`-f fixes`)

### Where the code lives

* `explain/counterfactual.py` (`generate_fixes`) already built the candidate fixes and the plan. Hardening fixes now also carry `Fix.services` and `Fix.directives`, and upgrade fixes `Fix.version`, so the renderer does not have to parse action text or re-derive which services a fix touches. The capability list comes from `threat.facts.service_dangerous_caps`, extracted from the fact builder so the rule engine and the fix share one definition.
* `report/fixes.py` turns `explanations.fix_plan[0]` into files: `FixPlan` (fixes and the chains they break), `DropIn`, `PackageCommands`, `Yaml` and `FixArtifacts`.
* `report/writer.py` gained directory formats: `FormatSpec.render_files` returns `relative path -> bytes`, and `write_reports` writes each file atomically under the format's directory. `render()` and `render_bytes()` refuse directory formats.

### Choices

| Question | Choice | Why |
|---|---|---|
| Which plan | the first `fix_plan` entry (the exact minimum-cost plan when one exists, else greedy) | "minimal fix plan" in the brief; other candidate fixes stay in the report |
| Which directives | only those a fix model rule breaks: `NoNewPrivileges=yes` (R4, R5, R8) and `CapabilityBoundingSet=~…` (R8) | the brief asks for directives that break a specific chain edge; `ProtectSystem=` and `RestrictSUIDSGID=` break no modelled edge today, so writing them would be unexplained |
| Comments | fix id, every chain broken (bounded to 10) with the step, and a "May break" note for every directive | the brief asks for both; reviewers need the why next to the line |
| Validation | each drop-in is parsed with `parse_unit_text`, merged with `Settings` and evaluated with `hardening.from_settings`; a mismatch raises `OutputError` | the brief asks to validate with the repo's own parser; failing loudly beats writing a directive that does nothing |
| Ansible vs Dockerfile | containers and images get Dockerfile lines; everything else gets the playbook | a playbook is meaningless for an image and a Dockerfile for a host |
| Ansible YAML | emitted by a small block-style emitter with fully escaped double-quoted strings | PyYAML is not a runtime dependency; tests load every playbook with `yaml.safe_load` |
| Optional changes (`chmod u-s`, `USER`) | commented out in the Dockerfile, tagged `never` in Ansible | not part of the computed plan; they can break things the model does not see |
| Unsafe input | strict patterns for names, versions and paths, shell quoting on top, single-line sanitised comments, unit names checked against the systemd grammar | everything comes from a possibly hostile image |
| `-o -` | refused for `fixes` | a directory cannot go to stdout |

### Not done

* No restart tasks: restarting services is an operational decision; the drop-in header and the playbook say a restart is needed.
* Language ecosystems without a standard upgrade command (Go, Maven, Cargo) get no command; the README lists them for a manual change.
