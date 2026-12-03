# Enrich an existing SBOM

Most teams already make SBOMs with Syft, Trivy or a build plugin, and they keep those
SBOMs in Dependency-Track or an artifact store. `startup-sbom enrich` does not replace
that SBOM. It takes it, scans the same system, and writes it back as a CycloneDX SBOM
with what an inventory tool cannot see: which packages run at boot, what starts them,
whether they listen on the network, SSVC decisions, attack chains, services, dependency
edges and vulnerabilities.

```bash
syft debian:12-slim -o cyclonedx-json=syft.cdx.json
docker save debian:12-slim -o debian.tar

startup-sbom enrich --sbom syft.cdx.json docker-archive:debian.tar
```

Besides the usual console summary it prints the join to stderr, in the form
`enrich: <n> matched, <n> only in the input SBOM (<n> files), <n> only in the scan`,
and writes `startup-sbom-out/sbom.cdx.json`.

`TARGET` is required. Reachability comes from the filesystem (unit files, ELF links,
setuid bits), so the target has to be the same system the input SBOM describes. Every
`scan` option works with `enrich` too: `--offline`, `--sources`, `--cdx-spec`, `-o`,
`--fail-on`, `-f` (repeatable). Without `-f`, `enrich` writes `-f cyclonedx`.
`startup-sbom scan --sbom IN.json TARGET` does the same thing.

## Input formats

The format is read from the content, never from the file name.

| Input | Recognised by | Notes |
|---|---|---|
| CycloneDX JSON 1.4, 1.5, 1.6, 1.7 | `bomFormat: "CycloneDX"` | Nested components, services, dependencies and vulnerabilities are kept. Legacy 1.4 `tools` entries become tool components |
| SPDX 2.3 JSON (2.2 accepted) | `spdxVersion` | Packages and files become components; `DEPENDS_ON` and the `*_DEPENDENCY_OF` relationships become dependencies; the one package the document `DESCRIBES` becomes the root |
| SPDX 3.0.1 JSON-LD | `@context` + `@graph` | `software_Package` and `software_File` elements; `dependsOn`, `hasDeclaredLicense` / `hasConcludedLicense`; `rootElement` is the root |

XML and tag-value SBOMs are not read. Convert them to JSON first (for example with
`cyclonedx-cli convert`).

## What the output contains

The output is a CycloneDX SBOM in the `--cdx-spec` version (1.6 by default).

* **Every input component stays**, with its bom-ref, purl, hashes, licenses and the
  input tool's own properties. Nothing the input tool found is dropped.
* **Matched components** take the place of the scanned package. They get the package's
  `startup-sbom:` properties and every dependency edge, service link and vulnerability
  Startup-SBOM has for it, all pointing at the input's bom-ref.
* **Components the scan did not see** are kept and marked
  `startup-sbom:observed=false`.
* **Packages only the scan found** are added, marked `startup-sbom:join=only-in-scan`.
* The input's root component (`metadata.component`) stays the root.
* `metadata.tools` lists the input's tools and Startup-SBOM.
* An `externalReferences` entry of type `bom` points at the input: a BOM-Link
  (`urn:cdx:<serial>/<version>`) for CycloneDX, the document namespace or id for SPDX,
  else the input file name. It carries the SHA-256 and SHA-512 of the input file.
* `metadata.properties` carries the join summary (`startup-sbom:enrich:*`).

The native report (`-f json`) and the other formats are the same as for `scan`.
`-f cdx-vex` points its BOM-Links at the enriched SBOM.

### Component properties

| Property | Value |
|---|---|
| `startup-sbom:observed` | `true` when the scan found this component, else `false` |
| `startup-sbom:join` | `matched`, `only-in-input` or `only-in-scan` |
| `startup-sbom:join:method` | how it matched: `purl`, `purl-noarch`, `name-version-type`, `name-version`, `os` |
| `startup-sbom:package:id` | the package id in the native report (`report.json`) |
| `startup-sbom:runs-at-boot` | `true` when a service started at boot (or the container entrypoint) runs or loads it |
| `startup-sbom:network-exposed` | `true` when a network peer can trigger it |
| `startup-sbom:triggers` | one per trigger: `kind subject (fired by)`, e.g. `boot systemd:ssh.service (network)` |
| `startup-sbom:ssvc` | strongest SSVC decision of its threats (`Act`, `Attend`, `Track*`, `Track`) |
| `startup-sbom:chain-ids` | one per attack chain that goes through it |
| `startup-sbom:reachability` and the other `startup-sbom:package:*` properties | as in `scan -f cyclonedx` |

`runs-at-boot`, `network-exposed`, `triggers`, `ssvc` and `chain-ids` are only set on
components the scan observed. An unobserved component gets no verdict.

## How components are matched

Tools write the same package differently. Syft keeps a Debian epoch in the purl
version (`@1:9.2p1-2`), Trivy moves it to an `epoch` qualifier. The `distro` qualifier
is `debian-12` in one and `debian-12.5` in the other. The join ignores those
differences and tries, in order:

1. **`purl`**: type, namespace, name, version (epoch included) and arch.
2. **`purl-noarch`**: the same without arch, when only one side names an arch. Two
   different arches never match, so multi-arch twins (`libc6:amd64`, `libc6:i386`)
   stay apart.
3. **`name-version-type`**: without the namespace, for derivatives (`pkg:deb/kali/...`
   against `pkg:deb/debian/...`). Components without a purl use this when a Syft or
   Trivy property (`syft:package:type`, `aquasecurity:trivy:PkgType`) gives their type.
4. **`name-version`**: for components with no type at all, only when exactly one
   scanned package has that name and version.

Other qualifiers and subpaths are ignored. Names are compared case-insensitively, and
PyPI names with `-`, `_` and `.` treated alike. The operating-system component matches
the identified OS by name and version (`debian 12.5` matches Debian 12). `file`
components are never matched; they are kept as `only-in-input` and counted on their own.

If nothing in the input matches a scanned package, the report gets a warning: the SBOM
is probably for a different system.

## Exit codes

| Code | When |
|---|---|
| 0 | done |
| 1 | `--fail-on` threshold reached |
| 2 | bad usage, including a missing `--sbom` for `enrich`, an unreadable file, unsupported format or version, or a document the CycloneDX library cannot read |
| 3 | internal error |

One malformed purl or hash in the input does not stop the run: the purl is kept as
`startup-sbom:input:invalidPurl`, the hash is dropped.

## Safety

The input SBOM is a host file you name, read the same way as `--boot-timing`: size
capped (256 MiB), parsed as JSON only, and nothing it references (URLs, BOM-Links,
external references) is ever fetched. See [SECURITY.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md),
item 13.

## Checking the result

```bash
cyclonedx-cli validate --input-file startup-sbom-out/sbom.cdx.json \
  --input-format json --input-version v1_6 --fail-on-errors
```

The test suite validates enriched output from Syft-style, Trivy-style, SPDX 2.3 and
SPDX 3.0.1 inputs against the CycloneDX 1.5, 1.6 and 1.7 JSON schemas bundled with
cyclonedx-python-lib.

Design choices and their reasons are in [the enrich design note](design/enrich.md).
