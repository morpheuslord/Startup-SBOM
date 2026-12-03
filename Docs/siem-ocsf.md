# SIEM / OCSF

`-f ocsf` writes `findings.ocsf.jsonl`: JSON Lines, one
[OCSF](https://schema.ocsf.io/) **Vulnerability Finding** event (class `2002`,
category `2` Findings) per open vulnerability match. The schema version is pinned to
**OCSF 1.10.0** (`metadata.version`), and the test suite validates every event against
the official 1.10.0 JSON Schema.

```bash
startup-sbom scan docker-archive:image.tar -f ocsf -o out
wc -l out/findings.ocsf.jsonl          # one event per finding; empty when there are none
```

Ship the file with whatever already moves JSON Lines into your SIEM or data lake:
Amazon Security Lake custom sources, Splunk (OCSF add-on), Microsoft Sentinel, Elastic,
Fluent Bit, Vector, or plain object storage.

## Mapping

| OCSF attribute | Value |
|---|---|
| `class_uid` / `category_uid` / `type_uid` | `2002` / `2` / `200201` (Vulnerability Finding: Create) |
| `time`, `finding_info.created_time` | scan start, epoch milliseconds |
| `severity_id`, `severity` | Unknown 0, Informational 1, Low 2, Medium 3, High 4, Critical 5 |
| `status_id` | 1 (New) |
| `confidence_id` | from the threat's (or the match's) confidence |
| `risk_score` | the threat risk score, 0-100 |
| `finding_info.uid` | the threat id `threat-<sha(vuln|pkg)>`, stable across scans of the same input |
| `finding_info.title`, `desc` | `CVE-… in <package> <version>`, the threat narrative |
| `finding_info.tags` | name/value pairs: `ssvc`, `kev` (date added), `kev_ransomware`, `reachability`, `threat`, `precondition`, `postcondition`, `chain` (one per attack chain) |
| `metadata.product` | `startup-sbom`, vendor, tool version |
| `metadata.uid` / `correlation_uid` | event id / the scan id (groups the events of one scan) |
| `vulnerabilities[].cve` | CVE id, every scored CVSS (`version`, `base_score`, `vector_string`), EPSS score and percentile, published/modified time, CWEs as `related_cwes` |
| `vulnerabilities[].advisory` | used instead of `cve` when the match has no CVE id (OCSF allows just one of `cve`, `advisory`, `cwe`) |
| `vulnerabilities[].affected_packages[]` | name, version, purl, in-image path, fixed-in version, package manager, architecture, epoch, licence, vendor |
| `vulnerabilities[].is_exploit_available` | true for KEV-listed CVEs and CVEs with a known public exploit (`--prefetch-intel`) |
| `vulnerabilities[].exploit_type` | `Known exploited (CISA KEV)` for KEV entries |
| `vulnerabilities[].is_fix_available`, `remediation.desc` | whether a fixed version exists, and the fix advice |
| `vulnerabilities[].related_vulnerabilities` | aliases and distribution advisories |
| `resources[]` | the target: `uid` image digest (else the reference), `type` Container Image / Container / Host / Root Filesystem, labels for target kind, platform, OS and image name |

Attack chains and supply-chain findings are not vulnerability findings, so they are
not emitted as separate events; each vulnerability event names the chains it takes
part in (`chain` tags), which is enough to join them back to the native report.

## Notes

- A match whose vulnerability has no CVE id keeps its CVSS score out of the event,
  because OCSF only carries CVSS inside the `cve` object; the severity still comes
  through `severity_id`.
- All text from the scanned system is cleaned of control and invisible characters
  and length-capped before it goes into an event.
