# Design note: rematch (B9) and the result cache (D1b)

Status: implemented. This note records the choices made and why.

## Goal

Re-evaluate an image against new vulnerability data without reading the image again,
and get exactly the report a fresh scan would give with the same data. Then use that to
make re-scans of unchanged images cheap.

## Where the pipeline splits

`pipeline.py` now has two halves with one boundary:

* **Inventory** (`_inventory`): OS, package databases, services, binaries, chroot probes,
  language packages, and the target-bound half of the supply-chain analysis.
* **Assessment** (`_assess`): vulnerability matching and enrichment, EOL, the
  report-bound half of the supply chain, threats/SSVC, intel prefetch, chains,
  explanations, finalisation.

A scan runs both; `rematch()` runs only `_assess` on a copy of the stored inventory.
There is one implementation of every assessment stage, so a rematch cannot drift from a
scan by construction. After the boundary a scan even resets `ctx.warnings` to the stored
inventory warnings, so both paths start the assessment from identical state.

The only stage that straddled the boundary was the supply-chain analysis: its repository,
integrity and unmanaged-code checks read the target, while the graph, blast radius and
vendor summaries depend on vulnerability matches. It is split into `supplychain.survey()`
(before matching) and `supplychain.assess()` (after), with `analyze()` kept as the
composition. Moving the survey before matching changes no result: matching, threats and
explanations never read `repository` or `provenance_flags` (checked by grep and by the
unchanged test suite). `coverage.vulnerability_ecosystems` moved from the OS stage to the
start of the assessment for the same reason: it only depends on `report.os` and the
`--no-derivative-fallback` matching option.

## What the report had to gain (schema 2.3, additive)

Everything the assessment reads was already in the report except:

| Missing | Why it is needed | Stored as |
|---|---|---|
| warnings/limitations of the inventory stages | the final lists are a union; without the split a rematch could neither keep the inventory ones nor drop stale matching ones | `inventory.warnings`, `inventory.limitations` |
| target-bound provenance findings | they come from repository indexes, file digests and file modes | `inventory.supply_chain.findings` |
| package → vendor map | attribution uses repository trust data read from the target | `inventory.supply_chain.vendors` |
| owners of running files | the running set consults the package file index | `inventory.supply_chain.file_owners` |
| symlink resolutions | the running set and the graph canonicalise paths through the target | `inventory.supply_chain.paths` (only entries that differ) |

The last two are recorded by the code that uses them: `compute_running()` and its path
canonicaliser write into the inventory during a scan and read from it during a rematch.
The record is taken at the end of the scan, after the graph has canonicalised its paths
too, so the replay is complete. In practice the analysers already store canonical paths,
so `paths` is usually empty; a dedicated test covers the case where it is not.

`inventory.scan_id/started/tool_version` name the scan that read the target and survive
rematches.

## Stages added later (identity, VEX, runtime evidence, registry)

* **Identity hints** are read in the OS stage and stored in `report.identity`, so the
  cloud-credential chain step (R13) and `terminal_privilege` come out the same in a
  rematch.
* **VEX** (`--vex`, vendor feeds) is applied inside vulnerability matching: assessment
  side. `rematch` takes `--vex` / `--vendor-vex`; the verdicts follow the files passed
  to the run, not the ones the original scan saw.
* **Runtime evidence** (`host:` only) reads `/proc`, so it moved into the inventory half
  (it used to run after matching). `loaded_in_memory` evidence is kept in
  `inventory.evidence`, `stale_library` findings in `inventory.supply_chain.findings`
  with the packages each names in `inventory.supply_chain.stale_packages`. The one part
  that depended on matching, raising a finding to high when its code is vulnerable, is
  `RuntimeEvidence.rate()`, run in the blast-radius stage of scans and rematches alike.
* **`registry:`** images get their identity from the manifest digest after the pull,
  like engine images; nothing is cached before that digest is known.
* The **`--sbom` overlay** is render-time and works unchanged with `rematch`.

## Making "rematch never reads the target" true

A rematch runs with `DetachedRootFS`, whose primitives raise `TargetError`. It is
deliberately not a `RootFSError`: the `try_*` helpers swallow those and would make a
missing target look like missing files, silently changing results. A stage that touches
the target during a rematch fails loudly (and in strict mode raises); a test enforces it.

## Equality: what is compared and how it was verified

`comparable(report)` is the canonical native JSON minus `metadata.scan_id`, `started`
and `finished`. The property `rematch(scan(x)) == scan(x)` is tested for six synthetic
roots (Debian with usr-merge, shared libraries, setuid, third-party repo and an unmanaged
service; Alpine/OpenRC; hostile strings, loops and dangling links; library directories
that loop; no package database; empty), each as `dir:` and `tar:`, through the JSON file
as well as in memory, online against a frozen fake intel snapshot (OSV, KEV, EPSS) and
offline. It was also checked by hand on `docker save` archives of `debian:trixie-slim`,
`postgres:16-alpine` and `rockylinux:9-minimal` and a `docker export` of UBI 9, with the
intel cache warmed online and then used offline (frozen).

"Frozen" matters: OSV query results are cached for six hours, so a rematch within that
window sees the same answers a scan would. That is the same behaviour as a re-scan.

## Result cache choices

* **Opt-in** (`scan --result-cache`, `ScanOptions.result_cache`). Writing inventories of
  every scanned image into the user cache is a new persistent write and changes what a
  plain `scan` does; existing pipelines keep their behaviour.
* **Key** = SHA-256 of (target scheme, content digest, tool version,
  `ScanOptions.inventory_key()`). Only inventory options are hashed
  (`ScanOptions.INVENTORY_OPTIONS`, with the boot-timing file by content); a test fails
  if a new option is added without being classified. Matching options stay out of the
  key because a hit is always re-matched with the current ones.
* **Content digest.** Archive files: SHA-256 of the file, computed before opening, so a
  hit skips extraction too. Image layouts and engine images: the manifest digest known
  after opening. Directories, the host and running containers are never cached: their
  content can change under the same name and hashing a whole tree costs as much as
  scanning it. A `registry:` target (D1a) can key by manifest digest before pulling.
* **What is stored.** The native report of the full scan, only if every inventory stage
  completed. On load it must parse, validate, carry an inventory and come from this tool
  version, otherwise it is ignored (and overwritten by the next store).
* **Where.** `<cache_dir>/results/<key[:2]>/<key>.json`, next to the existing `http/`
  and `intel/`, written atomically, files 0600 in 0700 directories. Pruned on store:
  older than 30 days of non-use (loads refresh the mtime) or beyond 512 entries.
  Pruning only touches regular files named like keys. SECURITY.md item 2 lists the write
  location and the threat of a writable cache directory.

## Not done

* `rematch` has no live dashboard (`--live`/`--journal`/`--ai-live`); it is short and
  batch-oriented. `--ai` was left out too; run `startup-sbom ai analyze` on the output.
* Engine images are keyed after export; skipping the export would need an engine
  `inspect` before acquisition.
* `startup-sbom db clear` still clears only `http/`; remove `results/` by hand.
