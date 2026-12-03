# Design note: CycloneDX metadata (C2)

Status: implemented. The brief asked for open choices to be confirmed first; the
maintainer pre-approved building, so this note records the choices made and why.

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
