# Compliance profiles

`--profile` checks the SBOMs a scan writes against a published minimum-elements list:

```bash
startup-sbom scan docker:nginx:1.27 -f cyclonedx -f spdx3 \
  --profile bsi-tr-03183 --profile cra -o out/
startup-sbom scan tar:rootfs.tar --profile ntia --profile-strict   # exit 1 on a gap
```

| `--profile` | Source | Version checked |
|---|---|---|
| `ntia` | NTIA, *The Minimum Elements For a Software Bill of Materials (SBOM)* | 12 July 2021 |
| `cisa` | CISA et al., *2026 Minimum Elements for a Software Bill of Materials (SBOM)* | v2.1, 29 July 2026 |
| `bsi-tr-03183` | BSI, *TR-03183-2: Software Bill of Materials (SBOM)* | v2.1.0, 20 August 2025 |
| `cra` | Regulation (EU) 2024/2847, the Cyber Resilience Act | as published 20 November 2024 |

The option can be repeated. Each profile is applied to every SBOM format chosen with `-f`
(`cyclonedx`, `spdx3`, `spdx`). If none was chosen, CycloneDX at `--cdx-spec` is checked
without being written. The judgement is made on the document as written, not on the
internal report, so a field only counts when it is really in the file.

Two files are written next to the other outputs:

* `conformance.json`: per profile and format, a summary and every requirement with `id`,
  `section`, `level` (`must`, `should`, `may`), `status`, `fieldPath`, `detail`, and,
  for per-component fields, `coverage` and up to five `missingIn` examples.
* `conformance.md`: the same results as a Markdown section (`## SBOM conformance`) that
  can be pasted into a report or a CI job summary.

`--profile-strict` exits with code 1 when a **MUST** requirement that an analysed SBOM
could meet is `not_met`. SHOULD and MAY items and `not_applicable` items never fail it.
`--profile` cannot be combined with `-o -`, because it writes files.

## The three statuses

Startup-SBOM writes **analysed** SBOMs: it inspects a built system or image. It does not
write the delivery SBOM a manufacturer produces from its build. Some requirements are
therefore outside what any filesystem scan can deliver, and nothing is ever filled in to
pass a check.

| Status | Meaning |
|---|---|
| `met` | The SBOM carries the field. For per-component fields, every component carries it. A value explicitly marked unknown (for example SPDX `NOASSERTION`) counts only where the source allows "unknown". |
| `not_met` | An analysed SBOM could carry the field, but this one does not. The detail says how many components lack it. |
| `not_applicable` | The requirement cannot be met from a filesystem scan (see below), or it is optional or "if it exists" and the scan found no value. If the SBOM carries the field anyway, the status is `met`. |

## Requirements a scan cannot meet

| Requirement | Why a scan cannot meet it | What to do |
|---|---|---|
| SBOM author: CISA-M1; BSI-S1 (email or URL) | CISA 2026 defines the author as "the entity operating the tool", and BSI asks for that entity's contact. Only the person or team running the scan knows who that is. Startup-SBOM records itself as the tool and never invents an author. NTIA 2021 does allow "some third party analysis tool" as the author, so NTIA-DF-6 is met by the tool entry. | Add the author when you publish the SBOM. |
| SBOM author signature: CISA-M2 | A signature must come from the author's key, after the document exists. | Sign the published file with a detached signature or an attestation. |
| Component hash: CISA-C3, CISA-C4; SHA-512 of the deployable component: BSI-C7 | The hash must be of the delivered artifact, such as the `.deb`, `.rpm` or wheel file. An installed system keeps the unpacked files, not that archive, and per-file digests are not a component hash. The only artifact hash the scan knows is the OCI image digest, which the SPDX 3 output records on the container package. | Use the build or delivery SBOM for artifact hashes. |
| Filename of the component: BSI-C4 | An installed package is many files. The name of the archive it was installed from is not kept on disk. | |
| Distribution (concluded) licence: BSI-C6 | BSI maps this field to the *concluded* licence, which is a legal finding by the SBOM creator. A scan can only report what package metadata *declares*; that is checked as BSI-CA4 and BSI-L1. | A licence review adds concluded licences. |
| Source code URI and URI of the deployable form: BSI-CA1, BSI-CA2 | "MUST if it exists". Installed-package databases record no source repository URL or download URL for the package. A homepage is not a source URI. | |
| Original licences: BSI-CA4 | "MUST if it exists". A package whose metadata declares no licence has none for a scan to report. The status is `met` when every component has one, and `not_applicable` otherwise, with a count. | |
| Optional fields: BSI-CO1, BSI-CO2, BSI-CO3 | MAY items: the effective licence is set by the SBOM creator; source-code hashes need the source; `security.txt` URLs are not in package metadata. | |
| Process duties: NTIA-PP-1, NTIA-PP-4, NTIA-PP-5, NTIA-PP-6; CISA-P1, CISA-P3, CISA-P5 | Frequency, distribution, access control and the handling of corrections describe how the author publishes SBOMs. One document cannot show them. | Cover them in your SBOM process. |
| Manufacturer duties: CRA Annex II(9), Annex VII(2)(b), Annex VII(8) | Telling users where the SBOM is, keeping it in the technical documentation, and handing it to market surveillance authorities are obligations of the manufacturer. | |
| CRA Article 13(24) | The Commission may set the SBOM format and elements by implementing act. Until one applies, BSI TR-03183-2 is the most concrete reference. | Use `--profile bsi-tr-03183` as well. |

## Gaps that can be closed

These are reported as `not_met` because an analysed SBOM could carry them:

* **Dependency completeness** (NTIA-PP-3, CISA-P4, BSI-C5). The SPDX 3 output marks every
  `contains` and `dependsOn` edge `completeness: noAssertion`, which is an explicit
  statement that the scan cannot prove the lists complete. The CycloneDX output has no
  `compositions` yet, and SPDX 2.3 has no field for it.
* **Generation context** (CISA-M5). SPDX 3 writes `software_sbomType` (`analyzed`, or
  `deployed` for `host:` and live containers). CycloneDX needs `metadata.lifecycles`, and
  SPDX 2.3 has no field for it.
* **SBOM version** (CISA-M9). CycloneDX writes `version`. SPDX 3.0.1 and SPDX 2.3 have no
  document version field.
* **Component producer and creator contact** (CISA-C1, BSI-C1). The distribution is
  recorded as the *supplier*. The producer (CycloneDX `manufacturer`/`authors`, SPDX 3
  `originatedBy`) and its email or URL are not written yet, although package databases
  often name a maintainer.
* **BSI executable, archive and structured properties** (BSI-C8, BSI-C9, BSI-C10). These
  are the `bsi:component:*` properties of the
  [BSI CycloneDX taxonomy](https://github.com/BSI-Bund/tr-03183-cyclonedx-property-taxonomy).
* **Identifiers** (NTIA-DF-4, CISA-C5, BSI-CA3). Packages from package databases have a purl. The operating
  system component and an image without a digest may not have one.
* **Licence identifiers** (BSI-L1). A declared licence string that is not a valid SPDX
  expression is written as a name in CycloneDX. SPDX outputs turn it into a `LicenseRef-`.
* **Format** (BSI-F1). BSI accepts only CycloneDX 1.6+ or SPDX 3.0.1+. Use the default
  `--cdx-spec 1.6` or `-f spdx3`, not `--cdx-spec 1.5` or `-f spdx`.

## Field paths

Every result names the field it read, in the syntax of the format checked. Examples:

| Fact | CycloneDX | SPDX 3.0.1 | SPDX 2.3 |
|---|---|---|---|
| Timestamp | `metadata.timestamp` | `CreationInfo.created` | `creationInfo.created` |
| Tool | `metadata.tools.components[].name/.version` | `CreationInfo.createdUsing → Tool.name` | `creationInfo.creators["Tool: …"]` |
| Supplier | `components[].supplier.name` | `software_Package.suppliedBy` | `packages[].supplier` |
| Identifiers | `components[].purl`, `.cpe` or `.swid` | `software_packageUrl` or `externalIdentifier` | `externalRefs[]` of type purl or CPE |
| Dependencies | `dependencies[]` reachable from `metadata.component` | `contains` or `dependsOn` reachable from `software_Sbom.rootElement` | `DESCRIBES`, `CONTAINS` or `DEPENDS_ON` from the document |

## Cross-check with sbomqs

A non-blocking CI job (`sbomqs-crosscheck` in `.github/workflows/ci.yml`) scans
`debian:12-slim` with every profile. It scores the same CycloneDX and SPDX 3 files with
[sbomqs](https://github.com/interlynk-io/sbomqs) v2.1.4, an independent scorer pinned by
image digest and run without network access: `--ntia-2021`, `--ntia` (CISA 2026) and
`--bsi-v21`. The job then compares the requirements that both tools judge
(`.github/scripts/sbomqs_crosscheck.py`):

* Requirements we mark `not_applicable` are skipped, because sbomqs scores them as plain
  failures.
* sbomqs has no CRA profile.
* One difference of interpretation is documented in the script. For SPDX 3, sbomqs counts
  only `DEPENDS_ON` edges from the primary component, while NTIA defines the dependency
  relationship as inclusion, which the SPDX 3 output states with `contains`.

Any other disagreement becomes a workflow warning.

## Dates for the CRA

Regulation (EU) 2024/2847 entered into force on 10 December 2024. Under Article 71, the
reporting duties of Article 14 for actively exploited vulnerabilities and severe
incidents apply from 11 September 2026. Chapter IV (notified bodies) applies from
11 June 2026. The rest of the regulation, including the SBOM duty of Annex I Part II
point (1), applies from 11 December 2027.

## Sources

* NTIA, [The Minimum Elements For a Software Bill of Materials (SBOM)](https://www.ntia.doc.gov/files/ntia/publications/sbom_minimum_elements_report.pdf), 12 July 2021. Section IV: data fields, automation support, practices and processes.
* CISA et al., [2026 Minimum Elements for a Software Bill of Materials (SBOM)](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom), v2.1, 29 July 2026. It replaces the August 2025 public-comment draft. See "SBOM Metadata", "Component Data", "Practices" and Appendix A.
* BSI, [TR-03183-2 v2.1.0](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf), 20 August 2025. Section 4 covers formats, 5.1 the level of detail, 5.2.1–5.2.5 the data fields, 6.1 licences, and 8.2 the CycloneDX and SPDX 3 field mapping.
* [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) (Cyber Resilience Act). Relevant parts: Article 3(39), Article 13(24), Article 71, Annex I Part II point (1), Annex II point (9), Annex VII points (2)(b) and (8).
