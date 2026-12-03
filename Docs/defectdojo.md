# DefectDojo

`-f defectdojo` writes `findings.defectdojo.json` in DefectDojo's **Generic Findings
Import** format, which every DefectDojo installation accepts without a plugin.

```bash
startup-sbom scan docker-archive:image.tar -f defectdojo -o out

curl -fsS -X POST "https://defectdojo.example.com/api/v2/import-scan/" \
  -H "Authorization: Token $DD_API_TOKEN" \
  -F scan_type="Generic Findings Import" \
  -F product_name="shop-api" -F engagement_name="startup-sbom" \
  -F auto_create_context=true -F close_old_findings=true \
  -F file=@out/findings.defectdojo.json
```

For later scans of the same product use `/api/v2/reimport-scan/` with the same
parameters: unchanged findings stay untouched, new ones are added, and with
`close_old_findings` the fixed ones are closed. The test type is shown as
**"Startup-SBOM Scan (Generic Findings Import)"**.

## What is in a finding

One finding per open vulnerability match (fixed and not-affected matches are left
out, as in SARIF), one per attack chain and one per supply-chain finding.

| DefectDojo field | Vulnerability finding |
|---|---|
| `title` | `CVE-… in <package> <version>` |
| `severity` | from CVSS / distribution severity: Critical, High, Medium, Low, Info (unknown) |
| `unique_id_from_tool` | the threat id `threat-<sha(vuln|pkg)>`, stable across scans of the same input |
| `vuln_id_from_tool`, `vulnerability_ids` | the vulnerability id, CVE first, then aliases |
| `component_name`, `component_version` | the package |
| `file_path` | the executable that runs the package, else its package database |
| `cvssv3`, `cvssv3_score` | the best CVSS 3.x vector |
| `cwe` | the first CWE |
| `epss_score`, `epss_percentile` | EPSS |
| `mitigation` | the fix: upgrade target or hardening advice |
| `impact` | the threat narrative (who can reach it, and what they gain) |
| `severity_justification` | CVSS, risk score, SSVC decision, KEV listing, EPSS, reachability |
| `description` | summary plus a table: package URL, reachability, attack path, services, threat id, attack chain ids, fixed versions |
| `tags` | `startup-sbom`, `vulnerability`, `ssvc:act` / `ssvc:attend` / `ssvc:track` / `ssvc:track-star`, `kev`, `kev:ransomware`, `exploit-available`, `reachability:<value>`, `threat:<id>`, `chain:<id>` |

Attack-chain findings use the chain id as `unique_id_from_tool`, `SSBOM-CHAIN` as
`vuln_id_from_tool`, list the steps in the description and tag the threats they
use; a chain your hardening already breaks is imported as inactive with a
`mitigated` tag. Supply-chain findings are tagged `supply-chain` and
`sc:<kind>`.

Filter on tags in DefectDojo, for example `ssvc:act` for "fix now" or `kev` for
known-exploited vulnerabilities.

## De-duplication

DefectDojo's default de-duplication for the generic importer hashes the title, CWE,
file path and description. Startup-SBOM therefore keeps the description to facts
that do not change between scans of the same input (no EPSS, risk score or scan id);
the daily-changing numbers live in `epss_score` and `severity_justification`. If you
prefer matching on the stable id, configure DefectDojo with

```text
DD_DEDUPLICATION_ALGORITHM_PER_PARSER={"Startup-SBOM Scan (Generic Findings Import)": "unique_id_from_tool"}
```

## Compatibility

Only long-standing Generic Findings Import fields are used: DefectDojo rejects a
whole file when one finding has a field it does not know, and newer fields
(`known_exploited`, `fix_available`, `purl`, ...) would break imports into older
installations. KEV, SSVC and chain information is therefore carried in tags and the
description.

A native DefectDojo parser (`dojo/tools/startup_sbom/`) that keeps the full structure
is planned as an upstream contribution to DefectDojo.

## Verified against

DefectDojo 3.5.400 (Docker Compose, API v2): a Red Hat UBI 9 scan imported as 22
active findings with severities, CWE, CVSS 3.1, EPSS, tags, components and file paths
intact; re-importing the same file, and a later file whose EPSS values had changed,
left all 22 findings untouched (no duplicates, nothing closed). The synthetic test
report with hostile strings, attack chains and supply-chain findings imported too.
