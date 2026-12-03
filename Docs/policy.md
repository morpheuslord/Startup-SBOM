# Policy and exceptions

`--fail-on` gates on one number: a severity or an SSVC decision. Real gates are more specific,
for example "fail if a network-reachable chain reaches root through a KEV vulnerability". Two
files cover that:

* a **policy** (`--policy startup-sbom.policy.yaml`): rules over findings that `fail` or `warn`;
* **exceptions** (`--exceptions .startup-sbom-exceptions.yaml`): accepted risks with an owner,
  an approver and an expiry date, for auditors.

Both are evaluated inside the scanner. No extra runtime is needed. A copy of the samples on this
page lives in the repository's `policy/` folder.

```console
$ startup-sbom scan docker-archive:image.tar -f json -f sarif \
    --policy startup-sbom.policy.yaml --exceptions .startup-sbom-exceptions.yaml
```

The same files can be applied to a report that was already written:

```console
$ startup-sbom policy check report.json --policy startup-sbom.policy.yaml -f markdown
```

## Findings

Rules and exceptions talk about *findings*. There are four kinds:

| Kind | One per | Finding id |
|---|---|---|
| `vulnerability` | active vulnerability match (`affected`, `no_fix_available`, `under_investigation`) | `threat-…`, the threat id of that vulnerability in that package |
| `chain` | attack chain | `chain-…` |
| `supply_chain` | supply-chain finding | `SC-…` |
| `eol` | the end-of-life distribution finding | `SC-…` |

Fixed and `not_affected` matches are not findings, so a rule never fails a build over something
the vendor has already fixed. The ids are the stable ids of the native report (see
[Outputs](outputs.md)): a scan of the same image gives the same ids.

## Policy file

```yaml
version: 1
rules:
  - id: no-kev-reachable-root
    description: A KEV-listed flaw on an execution path that is part of a chain to root
    when: { kev: true, reachable: true, chain_reaches: [root, container-escape] }
    action: fail
  - id: epss-high-exposed
    when: { epss_gte: 0.5, network_exposed: true }
    action: fail
  - id: eol-distro
    when: { finding_kind: eol }
    action: warn
```

* Every condition in one `when:` must hold. A list value means "any of these".
* `action` is `fail` (the run exits 1), `warn` (reported, exit code unchanged) or `info` (only
  recorded in the report).
* A field that does not apply to a finding kind never matches it. `{kev: true}` cannot match an
  EOL finding.
* Unknown fields, unknown values and wrong types are errors. An invalid policy exits 2 before
  the scan starts.

### Fields

`startup-sbom policy fields` prints this table. Every field names the native-schema properties it
reads; the scanner checks them against `startup-sbom schema`, so the list cannot drift from the
report format. Enum values are case-insensitive and `-` equals `_` (`container-escape`).

<!-- policy-fields:start -->
| Field | Takes | Applies to | Reads | Meaning |
|---|---|---|---|---|
| `finding_kind` | one of: `vulnerability`, `chain`, `supply_chain`, `eol` | all | `Report.vulnerabilities`, `Report.attack_chains`, `SupplyChain.findings` | What the finding is. |
| `id` | text | all | `Threat.id`, `AttackChain.id`, `SupplyChainFinding.id` | Finding id: `threat-…`, `chain-…` or `SC-…`. |
| `vuln` | text | vulnerability, chain | `Vulnerability.id`, `Vulnerability.aliases`, `AttackStep.vulnerability` | Vulnerability id or alias (any step of a chain). |
| `package` | text | all | `Package.name`, `Vulnerability.package_name` | Package name. |
| `purl` | text | all | `Package.purl`, `Vulnerability.package` | Package URL; without a version it matches every version. |
| `severity` | one of: `critical`, `high`, `medium`, `low`, `none`, `unknown` | all | `Vulnerability.severity`, `SupplyChainFinding.severity`, `AttackChain.score` | Severity (a chain's comes from its score). |
| `severity_gte` | at least: `critical`, `high`, `medium`, `low`, `none`, `unknown` | all | `Vulnerability.severity`, `SupplyChainFinding.severity`, `AttackChain.score` | Severity at or above this level. |
| `kev` | true/false | vulnerability, chain | `Vulnerability.kev` | Listed in CISA KEV (a chain: any of its vulnerabilities). |
| `epss_gte` | at least | vulnerability, chain | `Vulnerability.epss` | EPSS probability 0–1 at or above this (a chain: its highest). |
| `reachable` | true/false | vulnerability, chain | `Threat.reachability` | On an observed execution path (reachability other than `installed`). |
| `reachability` | one of: `network_service`, `boot_service`, `linked_by_service`, `on_demand_service`, `setuid`, `kernel`, `installed` | vulnerability | `Threat.reachability` | How the vulnerable package is reachable. |
| `network_exposed` | true/false | vulnerability, chain | `Threat.network_exposed`, `AttackChain.entry` | Reachable from the network (a chain: it starts at `remote`). |
| `ssvc` | one of: `Track`, `Track*`, `Attend`, `Act` | vulnerability, chain | `SSVC.decision`, `AttackChain.ssvc_decision` | SSVC decision. |
| `chain_reaches` | one of: `cloud_credentials`, `container_escape`, `host`, `persistence`, `root` | vulnerability, chain | `AttackChain.goal` | Goal of the chain, or of any chain the vulnerability is a step of. |
| `risk_gte` | at least | vulnerability, chain | `Threat.risk_score`, `AttackChain.score` | Risk score 0–100 at or above this. |
| `fix_available` | true/false | vulnerability | `Vulnerability.fixed_versions` | A fixed version is published. |
| `mitigated` | true/false | chain | `AttackChain.mitigated` | A hardening setting weakens the chain. |
| `supply_chain_kind` | text | supply_chain, eol | `SupplyChainFinding.kind` | Supply-chain finding kind, e.g. `third_party_repo`, `unsigned_package`. |
<!-- policy-fields:end -->

## Exceptions file

```yaml
version: 1
exceptions:
  - match: { vuln: CVE-2024-6387, purl: "pkg:deb/debian/openssh-server" }
    reason: "Port 22 not exposed; compensating control: bastion only"
    owner: platform-team
    ticket: SEC-1234
    approved_by: ciso-delegate
    expires: 2027-03-31
```

* `match` takes `id` (a finding id), `vuln` (id or alias) and `purl`. Every key given must
  match. A `purl` without a version covers every version; qualifiers given in the pattern must
  be on the package.
* `vuln` and `purl` only accept vulnerability and supply-chain findings. An attack chain is only
  accepted by its own `id`: accepting a CVE does not quietly accept every attack path built on it.
* `reason`, `owner`, `approved_by` and `expires` are required; `ticket` is optional.
* An exception is valid through the end of its `expires` day (UTC).

What happens to accepted findings:

* They stay in **every** report. The JSON report lists them under `policy.accepted` with the
  full exception, the Markdown and HTML reports have an "Accepted risk" table and mark the
  vulnerability rows, and SARIF results carry a `suppressions` entry (below).
* They are left out of `--fail-on`, `diff --fail-on-new` and the policy rules' verdict. Nothing
  else changes.
* VEX output (OpenVEX, CycloneDX VEX) does **not** mark them `not_affected`. Accepting a risk is
  not the same as not being affected.

What fails the run (exit 1):

* A **malformed** exceptions file (bad YAML, unknown key, missing field, empty `match`, invalid
  purl or date). This is checked before the scan starts.
* An **expired** exception. The scan still runs and every report is written, with the exception
  listed under "expired exceptions" and not applied, then the run exits 1.

An exception that matches nothing is listed as "unused" and turns the verdict into `warn`.

## Where the results go

| Output | What you get |
|---|---|
| JSON (`report.json`) | `policy`: `verdict` (`pass`, `warn`, `fail`), `reasons`, per-rule `matched` and `accepted` finding ids, `accepted` (finding + exception), `expired`, `unused`, file paths and SHA-256 of the policy and exceptions files |
| SARIF | accepted results get `suppressions: [{kind: "external", status: "accepted", justification: <reason>, properties: {owner, approvedBy, ticket, expires, match}}]`; results list matching rules in `properties.policyRules`; `run.properties.policy` holds the verdict; reasons appear as tool notifications |
| Markdown, HTML | a "Policy" section: verdict, reasons, rule table, "Accepted risk", expired and unused exceptions; accepted vulnerability rows say "accepted risk" |
| Console | a "Policy" panel under the header; when the verdict is not `pass` the reasons are printed on stderr, also with `--quiet` |

The exit code combines everything through one gate: exit 1 when `--fail-on` is reached by a
finding that is not accepted, when a `fail` rule matches a finding that is not accepted, or when
an exception has expired.

## Worked examples

### 1. Fail on KEV flaws that lead to root

Policy:

```yaml
version: 1
rules:
  - id: no-kev-reachable-root
    when: { kev: true, reachable: true, chain_reaches: [root, container-escape] }
    action: fail
```

On an image where sshd listens on port 22 with CVE-2024-6387 (KEV) and a chain
`remote → root` goes through it:

```console
$ startup-sbom scan docker-archive:web.tar -q --policy startup-sbom.policy.yaml
policy fail: rule no-kev-reachable-root (fail) matched 2 finding(s): threat-0ba65206c412, chain-3f1c…
$ echo $?
1
```

Both the vulnerability finding and the chain finding match: the chain because one of its steps
uses a KEV-listed vulnerability. A KEV entry in a package nothing runs does not match
(`reachable: true`), and neither does one that is reachable but not part of a chain to root.

### 2. Accept the risk while a fix is planned

The platform team cannot upgrade openssh this sprint. Port 22 is only reachable from a bastion.
They file an exception:

```yaml
version: 1
exceptions:
  - match: { vuln: CVE-2024-6387, purl: "pkg:deb/debian/openssh-server" }
    reason: "Port 22 not exposed; compensating control: bastion only"
    owner: platform-team
    ticket: SEC-1234
    approved_by: ciso-delegate
    expires: 2027-03-31
```

```console
$ startup-sbom scan docker-archive:web.tar -q -f json -f sarif \
    --policy startup-sbom.policy.yaml --exceptions .startup-sbom-exceptions.yaml --fail-on act
policy fail: rule no-kev-reachable-root (fail) matched 1 finding(s): chain-3f1c…
```

The vulnerability is now accepted: `--fail-on act` no longer counts its SSVC Act threat, and the
rule no longer counts the vulnerability finding. The chain still fails the rule. That is on
purpose: the exception accepted a CVE, not the attack path. Accept the chain explicitly if that
is the decision:

```yaml
  - match: { id: chain-3f1c… }
    reason: "Bastion-only SSH; chain reviewed in SEC-1234"
    owner: platform-team
    approved_by: ciso-delegate
    expires: 2027-03-31
```

In `results.sarif` the sshd result now carries:

```json
"suppressions": [{
  "kind": "external",
  "status": "accepted",
  "justification": "Port 22 not exposed; compensating control: bastion only",
  "properties": {"owner": "platform-team", "approvedBy": "ciso-delegate",
                 "ticket": "SEC-1234", "expires": "2027-03-31",
                 "match": {"vuln": "CVE-2024-6387", "purl": "pkg:deb/debian/openssh-server"}}
}]
```

On 1 April 2027 the same command exits 1 with
`policy fail: exception vuln=CVE-2024-6387 purl=pkg:deb/debian/openssh-server (owner platform-team) expired on 2027-03-31`,
and the finding counts again until someone renews or removes the exception.

### 3. Separate blocking from reporting

A team wants internet-facing, likely-exploited flaws and third-party packages on critical paths
to block, and everything about the supply chain to be visible without blocking:

```yaml
version: 1
rules:
  - id: exposed-and-likely-exploited
    when: { network_exposed: true, epss_gte: 0.2, severity_gte: high }
    action: fail
  - id: setuid-root-act
    when: { reachability: setuid, ssvc: [act, attend] }
    action: fail
  - id: third-party-packages
    when: { supply_chain_kind: [third_party_repo, unsigned_package] }
    action: warn
  - id: eol-distro
    when: { finding_kind: eol }
    action: warn
  - id: inventory-high-risk
    when: { risk_gte: 70 }
    action: info
```

`warn` rules show in the console, the reports and the SARIF notifications but keep the exit code
at 0. `info` rules only record which findings matched (`policy.rules[].matched`), which is handy
for dashboards that read `report.json`.

## Rego (OPA, conftest)

OPA is not embedded. The native JSON report is stable (see `startup-sbom schema`) so existing OPA
tooling can read it directly. `policy/rego/startup_sbom.rego` holds Rego versions of the sample
rules; they skip findings listed in `policy.accepted`, so they honour exceptions too.

```console
$ startup-sbom scan docker-archive:web.tar -f json -o out --exceptions .startup-sbom-exceptions.yaml
$ conftest test --policy policy/rego out/report.json
FAIL - out/report.json - main - no-kev-reachable-root: chain chain-3f1c… (remote -> root) uses KEV-listed CVE-2024-6387
WARN - out/report.json - main - eol-distro: Distribution release is end-of-life: debian 10
$ opa eval -d policy/rego -i out/report.json 'data.main.deny'
```

The Rego works on the raw report, so it is an approximation of the built-in fields: it reads
reachability from threats only (the built-in `reachable` also uses package reachability for
vulnerabilities without a threat).
