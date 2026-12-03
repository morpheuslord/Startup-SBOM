# Design note: enrich mode (B1) and CycloneDX metadata (C2)

Status: implemented. The brief asked for open choices to be confirmed first; the
maintainer pre-approved building, so this note records the choices made and why.
User documentation: [Enrich an existing SBOM](../enrich.md).

## B1: enrich mode

### Command

`startup-sbom enrich --sbom IN.json TARGET` is the `scan` command registered a second
time under the name `enrich`, with `--sbom` required. `scan --sbom` does the same.

* **Why not a separate command function:** `scan` has about 40 options. A second
  function would duplicate all of them and drift. Registering the same function keeps
  one option list; a `typer.Context` check makes `--sbom` mandatory for `enrich`.
* The cli.py change is the option, a 15-line `_load_enrichment` helper and the
  registration. Everything else lives in `src/startup_sbom/enrich/`.
* The input is read and parsed **before** the scan, so a bad file fails in a second
  with exit code 2 (`InputError` is a `TargetError`), not after a long scan.
* Without `-f`, `enrich` writes `-f cyclonedx`; `scan` still writes nothing by default.

### Plugging into the writer

Enrichment is a `BomOverlay` (a `Protocol` in `report/cyclonedx.py`) carried on
`RenderOptions.overlay`. `build_bom` builds the plain SBOM as before and hands it to
the overlay as its last step. So `-f cyclonedx`, `-o -`, `write_reports` and the
library API all produce the enriched SBOM with no new format name, and `-f cdx-vex`
asks the overlay for the enriched serial number and bom-refs so its BOM-Links stay
valid. Only the CycloneDX SBOM changes: the native report, SPDX, SARIF and the rest
are untouched.

### One object model

Every input is brought into the cyclonedx-python-lib object model: CycloneDX through
`Bom.from_json`, SPDX 2.3 and 3.0.1 by translating to CycloneDX JSON first. The merge
then works on one model, and the output goes through the same serializer as `scan`, so
it is schema-valid by construction and follows `--cdx-spec`.

Cost of that choice: fields the library does not model are lost, and input-only
features of a newer spec are dropped when writing an older one. Compositions,
annotations, formulation and definitions are not carried over: they are assertions
about the input document (a composition saying "complete" is no longer true once
components are added).

### Join

Key: type, namespace, name, epoch-qualified version, arch. Everything else in the purl
(`distro`, `upstream`, `repository_url`, subpath) is ignored, because tools disagree
on it (`debian-12` vs `debian-12.5`; epoch in the version vs in a qualifier). Methods,
strongest first: `purl`, `purl-noarch` (only when one side has no arch, so
`libc6:amd64` never matches `libc6:i386`), `name-version-type` (derivative namespaces;
components without a purl whose type a Syft/Trivy property names), `name-version`
(only when unambiguous). Name comparison is case-insensitive and PyPI-normalised.

The OS component is matched to the identified OS by name and version prefix. `file`
components are not joined: Startup-SBOM does not inventory files as components, so
they are `only-in-input` and counted separately in the summary.

When several input components match one package, the first in document order takes
the package's place (edges, vulnerabilities, services); the others get the same
properties plus `startup-sbom:join:duplicateOf`.

### Merge rules

* The input decides identity: a matched component keeps its bom-ref and every field.
  Startup-SBOM only adds properties.
* `startup-sbom:` properties already on an input component (an earlier enrichment) are
  replaced, so enriching twice gives one value per property, not two.
* The input root stays the root; our root's properties (target, OS) are added to it.
  For a container target, our OS component is replaced by a matched input OS
  component.
* Our bom-refs that collide with an input bom-ref get a `~startup-sbomN` suffix.
  Input elements without a bom-ref get `startup-sbom:input:N` (document order), so the
  output never depends on the library's random refs.
* Dependencies: our edges are mapped onto the input's refs and merged with the input's
  edges. Edges to elements that do not exist are dropped and counted in
  `startup-sbom:enrich:dropped-dependencies`.
* Vulnerabilities: ours (with `affects` mapped) plus the input's, except where ours
  already state the same id (or alias) for the same components.
* Serial number: new and deterministic, `uuid5(scan id, "enrich")`. The input's serial
  is kept in the `bom` external reference (BOM-Link), with the SHA-256 and SHA-512 of
  the input file.
* Lifecycles: ours plus the input's.

### Property names

The brief names `startup-sbom:observed`, `runs-at-boot`, `triggers`,
`network-exposed`, `ssvc`, `chain-ids`. These are used as given, even though older
`startup-sbom:` properties use camelCase leaves (`package:sourceName`); renaming either
set now would break consumers. Multi-valued ones (`triggers`, `chain-ids`) repeat the
property, as `threat:id` already does. Join bookkeeping: `startup-sbom:join`,
`startup-sbom:join:method`, `startup-sbom:join:duplicateOf`, `startup-sbom:enrich:*`.

The per-package verdicts reuse the threat engine: `classify()` for reachability and
`build_triggers()` for triggers, so they agree with the native report's threats. The
classifier only runs for packages that a service, binary or library link names (plus
kernel packages); every other package is "installed" by definition.

Registering the namespace in the CycloneDX property taxonomy is an external PR and is
not part of this change.

### Security model

No new host, subprocess or write location. The input is a host file the user names
(like `--boot-timing`): at most 256 MiB, regular files only, JSON only, nothing it
references is fetched, and malformed purls, serial numbers and hashes are dropped
before the library sees them. SECURITY.md item 13 says so.

## C2: CycloneDX metadata completeness

| Field | Value |
|---|---|
| `metadata.lifecycles` | `operations` for `host:` and live containers (target kind `container`); `post-build` for everything else (`dir:`, `tar:`, image archives and layouts). A `dir:` is treated as post-build: it is a filesystem at rest, often an extracted image or a mounted disk |
| `metadata.tools` | `startup-sbom` with group, name and version (already present; now tested) |
| `metadata.timestamp`, `serialNumber`, `version` | already present; now tested |

### BSI TR-03183 properties

From the [BSI property taxonomy](https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy):
`bsi:component:executable`, `archive`, `structured`, `filename`, `effectiveLicence`
(and the deprecated `associatedLicences`). Startup-SBOM analyses installed systems,
not delivery artefacts, so most of these cannot be derived honestly. What is set:

* `bsi:component:executable = executable` when the scan read code of the package as
  an ELF or script executable, or resolved it as a loaded library. The negative is
  never set: the scan does not read every file, so "not seen" is not "not executable".
* `bsi:component:filename` and `bsi:component:archive = no archive` for a Go main
  module or Rust root crate with an absolute location: that component *is* the binary
  file it was read from.

Not set, and why:

* `structured`, and `archive` for OS packages: the deployable `.deb`/`.rpm` is not on
  an installed system; its unpacked files are not that artefact.
* `filename` for Java: a jar can carry several artifacts' `pom.properties` (shading),
  so the jar name is not reliably the artifact's file.
* `effectiveLicence`: a legal conclusion by the SBOM creator, not something a scan
  derives. Declared licenses stay in `licenses`.
* SHA-512 component hashes: TR-03183-2 asks for the hash of the deployable component,
  which is not on an installed system, and the scan does not hash whole files. The one
  SHA-512 the tool truthfully has is the input file's in enrich mode, and that is
  written (on the `bom` external reference).
* Creator / manufacturer: Startup-SBOM is not the manufacturer of the scanned system.

Detached signatures (`--sign`) belong to B5.
