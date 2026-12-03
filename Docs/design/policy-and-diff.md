# Design note: policy as code, risk exceptions and diff mode (B3, B4)

Status: implemented. This note records the open choices from the roadmap brief and what was
decided. User-facing documentation lives in [Policy and exceptions](../policy.md) and
[Diff mode](../diff.md).

## Findings: what a rule or an exception talks about

Policy rules and exceptions both work on *findings*, a flat view over the native report built
by `startup_sbom.policy.findings.FindingIndex`. There are four finding kinds:

| Kind | One per | Finding id (existing stable scheme) |
|---|---|---|
| `vulnerability` | active vulnerability match (`affected`, `no_fix_available`, `under_investigation`) | `threat-<sha256(vuln id \| package id)[:12]>`, the threat id scheme |
| `chain` | attack chain | `chain-<sha256(entry + path)[:12]>` |
| `supply_chain` | supply-chain finding | `SC-<sha256(kind \| subject)[:12]>` |
| `eol` | the `eol_distro` supply-chain finding | same `SC-...` id |

No new id scheme was invented. A vulnerability finding always uses the threat id scheme, even
when the reverse engine did not build a threat for it, so an exception written against one scan
keeps matching the next scan of the same package version.

Fixed and not-affected vulnerabilities are not findings. A rule like `kev: true` must not fail
a build over a KEV entry the vendor has already fixed in the installed version.

## Field vocabulary

The vocabulary is a fixed table in `startup_sbom.policy.findings.VOCABULARY`. Each field names
the native-schema property it reads (`Vulnerability.kev`, `Threat.reachability`, ...). Enum
fields take their allowed values from the same schema (`$defs.Severity.enum`, ...). On first
use, and in a unit test, every source path is resolved against `Report.model_json_schema()`;
a missing path is an error, so a renamed model field cannot leave the vocabulary behind
unnoticed. `startup-sbom policy fields` prints the table, and the test suite checks that the
table in `Docs/policy.md` is the same one.

Conditions inside one `when:` are ANDed. A list value means "any of". Fields that do not apply
to a finding kind (for example `epss_gte` on a supply-chain finding) never match. That way
`{kev: true}` cannot match an EOL finding by accident.

Unknown fields, bad enum values and wrong value types make the policy file invalid. An invalid
policy file is a usage error (exit 2) and is detected before the scan starts.

## Why YAML needs PyYAML

The brief fixes the file format as YAML. The project had no YAML parser at runtime, so
`pyyaml>=6.0.2` was added as a dependency. Only `yaml.safe_load` is used: no tags, no Python
objects, and files are size-capped (1 MiB) before parsing.

## Exceptions

* `match` takes `id`, `vuln` and `purl`; every key given must match. `purl` without a version
  matches every version of the package; qualifiers given in the pattern must be present on the
  package purl. A `vuln` matches the vulnerability id or any alias.
* `reason`, `owner`, `approved_by` and `expires` are required; `ticket` is optional.
* `expires` is a date. An exception is valid through the end of that day (UTC).
* A malformed file (bad YAML, unknown key, missing field, empty match) fails the run with exit 1
  before the scan starts, because the brief says malformed exceptions fail the run.
* Expired exceptions do not stop the scan. They are not applied, they are listed under
  "expired exceptions" in every report, and the run exits 1 after the reports are written. CI
  keeps the artefacts that show what expired.
* Exceptions that match nothing are listed as "unused" and turn the verdict into `warn`. They
  do not fail the run.
* Accepted findings stay in every report and in VEX exactly as before. VEX renderers never look
  at exceptions, so accepted risk is never turned into `not_affected`.

## One gate

`--fail-on` and the policy share one gate, `startup_sbom.policy.gate.Gate`. The old
`cli.policy_violated` now calls it, so the TUI and the CLI keep the same behaviour. The gate:

1. drops findings covered by a valid exception,
2. applies the `--fail-on` threshold exactly as before to what is left,
3. fails when the policy verdict is `fail` (a `fail` rule matched a finding that is not
   accepted, or an exception expired).

`diff --fail-on-new` calls the same gate with only the new vulnerabilities and the threats that
are new or moved to a higher SSVC decision.

## Results in reports

`Report.policy` (native schema 2.3, additive) holds the verdict, per-rule matches, accepted risk
with the full exception data, and expired and unused exceptions. SARIF adds a `suppressions`
entry (`kind: external`, `status: accepted`, `justification` = reason, owner, ticket, approver
and expiry as properties) to every result of an accepted finding, lists matching rules in
`properties.policyRules`, and adds a run-level `properties.policy` summary. The Markdown and
HTML reports get a "Policy" section with an "Accepted risk" table.

## Rego

OPA is not embedded. `policy/rego/startup_sbom.rego` holds Rego versions of the sample rules
over `-f json`, usable with `conftest test` or `opa eval`. The Rego reads the same native JSON,
including `policy.accepted`, so it can honour exceptions too.

## Diff

`startup-sbom diff OLD.json NEW.json` compares two native reports. Choices:

* Packages are matched by identity (purl type, namespace, name and `arch` qualifier, without
  version or `distro`), so a version bump is a change, not a remove and an add.
* Vulnerabilities and SSVC changes are matched by vulnerability id plus package identity, so an
  upgrade that does not fix a CVE does not show it as both fixed and new.
* Attack chains are matched by their stable chain id, as the brief asks. A chain id includes the
  threat id, which includes the package version, so upgrading a package that keeps a chain shows
  it as removed and new. This is reported as is; it is what the id scheme means.
* Supply-chain findings are matched by kind plus subject identity.
* Hardening regressions cover service sandboxing (user, `NoNewPrivileges`, private namespaces,
  protections, capabilities, exposure score), container settings, and new setuid, setgid or
  file-capability binaries.
* Output formats are `markdown` and `json`. They do not go through `report/writer.py` because
  the input is a pair of reports, not one `Report`; the diff module keeps its own two-entry
  registry and writes with the shared `atomic_write`.
* The Markdown starts with a hidden marker, `<!-- startup-sbom-diff -->`, so a sticky PR comment
  can be found and updated.

## GitHub Action

New inputs: `policy`, `exceptions`, `baseline-path`, `baseline-artifact`, `fail-on-new`,
`pr-comment` and `github-token`. With a baseline the action adds `json` to the formats, runs
`diff`, writes the Markdown to the job summary and, on `pull_request`, posts or updates one
comment with `gh pr comment --edit-last --create-if-none`. Comment failures (fork PRs with a
read-only token) are warnings, not errors. `baseline-artifact` downloads the newest artifact of
that name from the default branch through the GitHub REST API (`actions: read`).
