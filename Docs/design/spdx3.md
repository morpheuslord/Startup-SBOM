# Design note: SPDX 3.0.1 output (C1)

Status: built. This note records the choices made for `-f spdx3`.

## Choices

| Question | Decision | Why |
|---|---|---|
| Serialisation | JSON-LD with the official context `https://spdx.org/rdf/3.0.1/spdx-context.jsonld`, written by hand like the 2.3 output | No runtime dependency is needed; the official bindings are used in tests only |
| Shared shaping | `SpdxInventory`, `Licenses`, `supplier_name` and `source_info` in `report/spdx.py` are used by both SPDX renderers | The two documents agree on packages, suppliers and edges, and the 2.3 output is byte-identical to before |
| Element IDs | `<project>/spdx3/<os>-<uuid5(scan id)>#SPDXRef-<kind>-<sha>` | Same stable hash scheme as SPDX 2.3, in a separate namespace |
| Creator | `createdBy` is a `SoftwareAgent` "startup-sbom"; `createdUsing` is a `Tool` "startup-sbom-<version>" | `createdBy` must be an Agent; a scanner has no human author to claim |
| SBOM type | `analyzed` for images, archives and directories; `deployed` for `host:` and live containers | These are the SPDX definitions for SBOMs produced by inspecting an artifact after its build and for an inventory of a running system |
| Profiles | `core`, `software`, `simpleLicensing`, `security` | Only the profiles the document uses |
| Licences | `hasDeclaredLicense` relationship to a `LicenseExpression`; a non-SPDX string becomes a `LicenseRef-` that `customIdToUri` maps to a `SimpleLicensingText` holding the declared text | This is how the SimpleLicensing profile represents a custom licence without inventing an SPDX id |
| Vulnerabilities | One `security_Vulnerability` per id; per match a `hasAssociatedVulnerability` edge, one VEX assessment, plus CVSS v2/v3/v4, EPSS, KEV (`ExploitCatalog`, type `kev`) and SSVC assessments | Covers what the Security profile can express from the native report |
| VEX status | `openvex.assessments()`, the same conservative logic as OpenVEX and CycloneDX VEX | One decision procedure for every VEX format |
| Supplier of a VEX assessment | Startup-SBOM's agent for its own verdicts; the distribution's organisation when the status is copied from the distribution advisory (omitted if the distribution is unknown) | Says who actually made the statement |
| Decimals | Written as decimal strings (`"8.1"`) | A JSON float is read as `xsd:double` and fails the SHACL `xsd:decimal` constraint |
| Missing data | Left out | In SPDX 3 absence means "no assertion"; a CVSS entry without score or vector, EPSS without percentile, or a supplier nobody declared is never filled in |
| Image digest | The container package gets `verifiedUsing` with the OCI digest (`sha256`), commented "OCI image digest" | The scan knows that hash; no file-level hashes are claimed |

## Validation

`tests/report/test_spdx3.py` validates every report variant with the official
`spdx3-validate` engine (JSON Schema plus SHACL) and loads it with the official
`spdx-python-model` bindings. The JSON Schema, SHACL model and JSON-LD context are the
spdx.org 3.0.1 files pinned in `tests/report/schemas/`. The tests never touch the
network, because the context is inlined before rdflib parses the document. Both
packages are test-only dependencies.
