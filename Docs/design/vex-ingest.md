# Design note: VEX ingest (B2) and CSAF VEX output (C3)

Status: implemented. This note records the choices made and why; the user-facing rules
are in [Vulnerabilities and Threats](../vulnerabilities-and-threats.md#vex-ingest) and
[Outputs](../outputs.md).

## Goals

* Apply what distribution vendors and operators already know about exploitability, so a
  match that the vendor marks `not_affected` stops being an actionable finding.
* Keep every such decision visible and attributable in the report.
* Emit a CSAF 2.0 VEX document with the same conservative statuses as the OpenVEX output.

## Where it sits

`vulns/match.py` runs sources → merge → KEV/EPSS enrichment → **VEX**. VEX comes last
because the KEV safety rule needs the KEV flag. It changes `Vulnerability.status` (and
records `status_before_vex`), so everything downstream — threats, the summary, `--fail-on`,
SARIF, the VEX writers — follows from the one status field with no further changes.

Code: `src/startup_sbom/vulns/vex/`

| Module | Role |
|---|---|
| `statements.py` | `VexStatement` / `VexProduct` (one shape for all formats), `PurlMatcher` |
| `documents.py` | `VexFormat` readers: `OpenVexFormat`, `CycloneDxVexFormat`, `CsafVexFormat`; `VexDocument.parse/load` |
| `feeds.py` | `VendorVexFeed` with `RedHatVexFeed` and `SuseVexFeed`: index, per-CVE fetch, cache, `db update` sync, platform CPE rules |
| `apply.py` | `VexApplier`: matching statements to findings and the precedence rules |

The C3 writer is `report/csaf.py`. It reuses `report/openvex.assessments()`, so the status
logic exists once; `assess()` learned to honour an ingested statement that decided a status.

## Choices

1. **Statuses reuse `VulnStatus`.** The four VEX statuses are already values of it, so no
   second enum; the report model gains only `VexClaim`, `Vulnerability.vex`,
   `Vulnerability.status_before_vex` and `Coverage.vex_sources` (schema 2.3, additive).
2. **VEX never adds findings.** Vendor feeds are fetched per matched CVE. Enumerating every
   CVE a vendor tracks per package would need the full archives (Red Hat:
   `csaf_vex_<date>.tar.zst`, about 450 MB, zstd, not in the 3.11 standard library), and
   adding matches from a second data source belongs in a matcher, not here.
3. **Per-CVE fetch keyed by change time.** `changes.csv` lists every document with its last
   change. Each document is cached under `path@change-time`, so a scan never re-downloads an
   unchanged document and a changed one is fetched automatically. The list of cached
   documents is kept as a small manifest, which `db update` uses to refresh changed and
   drop withdrawn documents (`deletions.csv` is not needed: a withdrawn file leaves
   `changes.csv`). Fetches run on 8 threads, like OSV hydration.
4. **Path from the index, not from the CVE id.** SUSE files `cve-1999-0003.json` under
   `2023/`, so the year directory is not the CVE year. Only paths of the form
   `YYYY/cve-YYYY-N.json` are accepted from the index, which also rules out traversal.
5. **Vendor statements must be platform-scoped.** A CSAF component is only applied through a
   relationship whose platform CPE is the scanned system (same RHEL major, or the exact EUS
   minor; same SLE version and service pack). That is how a Red Hat statement reaches the
   same source package on Rocky Linux and AlmaLinux, which rebuild RHEL; the claim says so
   in its note. CentOS Stream, Oracle Linux, Amazon Linux and other rpm distributions are
   not rebuilds of a RHEL minor release and do not get Red Hat VEX.
6. **Vendor statements only lower a match.** Their `affected` / `under_investigation` are
   citations. Red Hat's `known_affected` + `no_fix_planned` would otherwise turn findings
   into `will_not_fix`, which the summary and `--fail-on` do not count — a silent drop.
7. **KEV conflict refuses the downgrade** (for `not_affected` and for `fixed`). The brief
   asks to keep such a finding visible with a warning; keeping it actionable is the safer
   reading of "visible", and the citation still shows what the vendor said. Measured on
   UBI 9.2 this fires for CVE-2023-44487 (HTTP/2 rapid reset), where Red Hat marks the EUS
   build of libnghttp2 fixed.
8. **Operator VEX wins** over vendor VEX regardless of timestamps; inside one origin the
   newest statement wins and ties go to the most conservative status. Operator
   `not_affected` on a KEV CVE is applied (it is an explicit decision) with a warning.
9. **Untrusted input.** VEX files and feed documents are capped at 64 MiB, parsed as JSON
   only, unknown fields ignored, malformed statements skipped, free text cut to 500
   characters. A `--vex` file that is not VEX at all exits 2 before the scan starts. The
   report identifies files by name and SHA-256 prefix, not by host path.
10. **Network.** Two new allow-list entries, both path-prefixed rather than whole hosts:
    `security.access.redhat.com/data/csaf/v2/vex/` and
    `ftp.suse.com/pub/projects/security/csaf-vex/` (SECURITY.md item 6).
11. **CSAF output.** One `full_product_names` entry per package with a matched vulnerability
    (purl helper, id `CSAFPID-<sha256(package id)[:12]>`), one vulnerability per id. The
    profile's rules beyond the JSON schema are met and tested: notes on every vulnerability,
    a flag or impact statement for every `known_not_affected` product, a remediation for
    every `known_affected` product, no product in two status lists. Publisher category is
    `other`: the tool reports on a system, it is not the software vendor. An empty scan
    yields a schema-valid document without `vulnerabilities` (the schema forbids an empty
    list). The official OASIS schema and the three FIRST CVSS schemas it references are
    pinned in `tests/report/schemas/` next to the other vendored schemas, and resolved
    offline in tests.

## Feeds evaluated (2026-12-03)

| Vendor | Result |
|---|---|
| Red Hat | `https://security.access.redhat.com/data/csaf/v2/vex/` — per-CVE CSAF 2.0 VEX, `changes.csv`, `deletions.csv`, `index.txt`, `archive_latest.txt` → `csaf_vex_<date>.tar.zst`. About 79 800 documents. **Implemented.** |
| SUSE | `https://ftp.suse.com/pub/projects/security/csaf-vex/` — per-CVE CSAF 2.0 VEX with the same `changes.csv` / `index.txt` / `deletions.csv` layout; platform CPEs `cpe:/o:suse:sles:15:sp6`, `cpe:/o:opensuse:leap:15.6`, component purls such as `pkg:rpm/suse/liblzma5@?upstream=xz.src.rpm`. **Implemented** (fixture-tested; no SLES image was scanned). |
| Canonical | `https://security-metadata.canonical.com/vex/` — only `vex-all.tar.xz` (about 80 MB of OpenVEX), no per-CVE files or change index. Ubuntu's statuses already reach OSV.dev, which Startup-SBOM uses for Ubuntu. **Not implemented**; an operator can still pass individual Ubuntu OpenVEX files with `--vex`. |

## Measured effect (2026-12-03, same cache, vendor VEX off → on)

"Actionable" is `summary.vulnerabilities` (statuses `affected`, `no_fix_available`,
`under_investigation`).

| Image | OS | Off | On | Change |
|---|---|---|---|---|
| `rockylinux:9-minimal` | Rocky 9.9 | 40 | 40 | 0 |
| `registry.access.redhat.com/ubi9/ubi:latest` | RHEL 9.9 | 21 | 21 | 0 |
| `registry.access.redhat.com/ubi9/ubi:9.2` | RHEL 9.2 | 717 | 713 | −4 (curl CVE-2023-38545/38546 on the 9.2 EUS build), plus 1 KEV refusal |
| `rockylinux:9.2-minimal` | Rocky 9.2 | 490 | 490 | 0 |

The drop is small because Startup-SBOM already matches RHEL-family systems against the
distributions' own advisories through OSV.dev (fixed-version data), not against upstream
CPE ranges; every remaining match has a released fix that Red Hat also lists as `fixed`
at a newer build. Vendor VEX removes the stream mismatches that remain (an EUS build that
already carries the fix) and will matter more with `--sources nvd` and operator VEX.
