# Design note: conformance profiles (C4)

Status: built. This note records the choices made for `--profile`, `--profile-strict` and
the sbomqs cross-check. The user documentation is [Compliance profiles](../compliance.md).

## Choices

| Question | Decision | Why |
|---|---|---|
| What is judged | The SBOM document as rendered (`render()` + JSON), read back by a format reader (`conformance/facts.py`), not the native `Report` | A field counts only if it is really in the file a consumer receives. Changes to the renderers, including C2's CycloneDX metadata work, are picked up without touching the profiles |
| Formats | Every SBOM format chosen with `-f` (`cyclonedx`, `spdx3`, `spdx`); CycloneDX at `--cdx-spec` when none was chosen | Field paths and verdicts differ by format. BSI, for example, rejects SPDX 2.3 and CycloneDX 1.5 |
| `cisa` profile | The final *2026 Minimum Elements* (v2.1, 29 July 2026), not the August 2025 draft named in the brief | The draft was finalised. The final version renames and adds fields (author signature, format name and version, tool version, SBOM version, hash algorithm). sbomqs also maps `--ntia` to it |
| Statuses | `met`, `not_met`, `not_applicable` | `not_applicable` means "cannot be met from a filesystem scan", or optional / if-it-exists with no value. It is never used to hide a gap the tool could close |
| Strictness | `--profile-strict` fails on `not_met` MUST items only; exit code 1 (the existing policy code) | SHOULD and MAY items are advice. Exit codes stay 0/1/2/3 |
| Author, signature, archive hash, concluded licence | `Relaxed` check: `met` if the document has the field, otherwise `not_applicable` with the reason | The honesty rule says never to invent them; if a later feature (an author option, B5 signing) adds them, the result becomes `met` |
| Producer vs supplier | CISA-C1 reads the producer (CycloneDX `manufacturer`/`authors`, SPDX 3 `originatedBy`), not the supplier | CISA 2026 defines the producer as the entity that created the component. sbomqs makes the same distinction |
| NTIA author | The generating tool counts | NTIA 2021 (p. 10) names "some third party analysis tool" as a valid author |
| "Unknown" values | Count only where the source allows them (CISA producer, version, licence, hash) | CISA 2026 asks for "unknown" to be stated explicitly; NTIA and BSI do not accept it |
| Catalogue | Plain data (`conformance/profiles.py`); one `Check` subclass per kind of test (`conformance/checks.py`) | Adding a profile or a requirement needs no new code |
| Output | `conformance.json` (`format: startup-sbom-conformance`, `formatVersion: 1`) and `conformance.md`, both written atomically like other reports | The Markdown section can be pasted into reports and job summaries |

## Changes to the SPDX 3 output made for this item

* `contains` and `dependsOn` relationships carry `completeness: noAssertion`. Static
  analysis cannot prove an inventory complete (unmanaged files, dropped dependency
  alternatives). Saying so is the explicit "known unknown" that NTIA and BSI ask for.
* A `describes` relationship from the SBOM to its root element. `rootElement` already
  names the root; the edge lets consumers that look for the SPDX 2 pattern find the
  primary component. sbomqs is one such consumer.

## Cross-check

The `sbomqs-crosscheck` job in `ci.yml` is non-blocking. sbomqs is pinned by OCI index
digest (v2.1.4, `sha256:1fc9edbb…a910`) and run with `--network none`. The comparison
script maps requirement ids to sbomqs `section_data_field`s and skips our
`not_applicable` items. One known difference of interpretation (SPDX 3 `contains` as the
NTIA dependency relationship) is recorded in the script. A local dry run against
`debian:12-slim` showed no other disagreement.

## Follow-ups for other items

* C2 (CycloneDX metadata): `metadata.lifecycles`, `compositions`, and the
  `bsi:component:*` properties will turn CISA-M5, the completeness items and
  BSI-C8/C9/C10 to `met` for CycloneDX without any change here. sbomqs also reports
  `broken-dependency` for CycloneDX, because `dependencies[]` references service
  bom-refs (`svc:…`).
* B5 (signing): an inline CycloneDX `signature` would make CISA-M2 `met`. A detached
  signature stays outside the document and therefore `not_applicable`.
