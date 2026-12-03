# Design note: attestations (B5) and integrations (B6)

Status: built. This note records the choices made and why, so they can be revisited.

## B5: signed SBOM/VEX attestations

**Composite action.** New inputs `attest` (default `false`), `image`, `digest` and a
new output `attestation-url`. When `attest` is true:

- a separate *Check attestation inputs* step runs **before** the scan and fails fast
  (exit 2) unless `digest` is `sha256:<64 hex>`, `image` is a plain lowercase name
  without `@digest`, and `cyclonedx` is among `formats`. We do not silently add
  `cyclonedx`: the user's `formats` stays the single source of truth, and the error
  says what to change.
- `actions/attest` runs with `sbom-path`, `subject-name`, `subject-digest` and
  `push-to-registry: true`, pinned to the SHA already used in `release.yml`
  (`1e69f48…`, v4.2.2). At that SHA `sbom-path` is a supported input (checked against
  the action's `action.yml`).
- It runs **after** the SARIF upload and **before** the exit code is applied, so an
  image that fails the `fail-on` gate is still attested. The SBOM is a fact about the
  image regardless of the policy outcome.
- Permissions are documented, not requested (composite actions cannot request them):
  `id-token: write`, `attestations: write`, `artifact-metadata: write` (storage
  record, default on in v4) and `packages: write`, plus a registry login.

The edits are kept to separate blocks (inputs after `sarif-category`, one output, two
new steps) so the parallel B3 edits (`policy`, `exceptions`, `baseline-*`) merge
cleanly.

**Non-GitHub CI.** Documented recipes only: `cosign attest --type cyclonedx|openvex`
for in-toto attestations and `oras attach` for OCI referrers (with the `--sign`
bundle attached alongside). We do not shell out to cosign/oras: they would be new
subprocesses outside the security model for no gain over a documented command.

**`scan --sign`.** Optional extra `startup-sbom[sign]` (`sigstore>=4.5,<5`).

- Signs every SBOM/VEX file of the scan (`cyclonedx`, `spdx`, `spdx3`, `openvex`, `cdx-vex`, `csaf-vex`)
  as a *message signature* (`Signer.sign_artifact`), one session and one Fulcio
  certificate for all files, and writes `<file>.sigstore.json` beside each one, the
  default name `sigstore verify` looks for. A DSSE/in-toto statement was not used:
  there is no image subject locally, and blob bundles verify with both
  `sigstore verify` and `cosign verify-blob --bundle`.
- Identity order: `SIGSTORE_ID_TOKEN`, then ambient CI credentials
  (`sigstore.oidc.detect_credential`), then the interactive browser flow, only on a
  TTY; otherwise a clear error instead of a hang.
- Preflight before the scan (exit 2): refuses `-o -`, `--offline`, scans without a
  signable format, and a missing extra.
- All files are signed before any bundle is written, and bundles are written with
  the same atomic, symlink-refusing writer as reports.
- Network: sigstore-python does its own I/O, so the Sigstore hosts are not added to
  `ALLOWED_HOSTS` (the scan client must never reach them). They are listed in
  `net.SIGSTORE_HOSTS` and SECURITY.md item 6, with what is sent and what becomes
  public (identity in the certificate and the Rekor entry).
- Tests replace the sigstore modules with fakes in `sys.modules`, so they run with or
  without the extra installed. mypy checks the real sigstore API in CI
  (`--all-extras`).

## B6: integrations

### Dependency-Track: `startup-sbom upload dtrack`

- New `upload` command group in its own package (`startup_sbom/upload/`); `cli.py`
  only registers it.
- Uses the existing `HttpClient`, extended rather than duplicated:
  - The server is a `ScopedOrigin` (the registry target's mechanism) added with
    `HttpClient.allow()` to that command's client only. `ScopedOrigin.for_server(url)`
    validates the user's URL (HTTPS, any port since Dependency-Track often runs on
    8443, no userinfo/query/fragment) and keeps its base path as the only prefix.
  - `X-Api-Key` is a secret header bound to no public host; only a `ScopedOrigin`
    with `credentials=True` may receive it, and it is stripped on cross-host redirects.
  - `send_json(method, ...)` generalises `post_json` (now a wrapper) for `PUT`.
  - `NetworkError.status` keeps the HTTP status so the uploader can explain 401/403/404.
- Flow: `PUT /api/v1/bom` (base64, `autoCreate` default on) → poll
  `/api/v1/event/token/{token}` when a VEX follows or `--wait` → `PUT /api/v1/vex`.
  Server tokens are validated before use in a URL path.
- The API key comes only from `DTRACK_API_KEY`; never a CLI flag (process lists,
  shell history).
- Local validation (URL, key, CycloneDX `bomFormat`, VEX has vulnerabilities, name
  lengths, 128 MiB cap) happens before any request and exits 2; server/network
  failures exit 3.

### DefectDojo: `-f defectdojo`

- Generic Findings Import JSON, test type `Startup-SBOM` (DefectDojo shows it as
  "Startup-SBOM Scan (Generic Findings Import)").
- One finding per open vulnerability match (fixed/not-affected excluded, as SARIF),
  per attack chain (inactive when mitigated) and per supply-chain finding.
- Only long-standing fields: DefectDojo rejects a whole file on an unknown field, and
  `known_exploited`, `fix_available`, `purl`, `cwes` are recent. SSVC, KEV,
  reachability, threat and chain ids go into tags and the description.
- The description holds only facts stable across scans of the same input, because
  DefectDojo's default hash includes it. EPSS/risk/SSVC go to `epss_*` and
  `severity_justification`. Verified: reimport with changed EPSS left all findings
  untouched.
- `unique_id_from_tool` is the threat id `threat-<sha(vuln|pkg)>` (made public as
  `threat.reverse.threat_id_for`, shared with the policy findings, so matches without
  a threat get the same scheme).

### SIEM: `-f ocsf`

- JSON Lines, OCSF **1.10.0** (the current stable release on schema.ocsf.io on
  2026-12-03), class 2002, activity Create. One event per open vulnerability match.
- The official schema (`/schema/1.10.0/classes/vulnerability_finding`, no profiles,
  SHA-256 `80df4c61…`) is vendored in `tests/report/schemas/` and every event of the
  test reports is validated against it.
- OCSF's `just_one` constraint on `cve` / `advisory` / `cwe` is respected: CVE when
  there is one (CVSS, EPSS and CWEs inside it), else the advisory id.
- KEV has no OCSF attribute: `is_exploit_available` + `exploit_type` + a `kev` tag.
  SSVC, reachability, pre/postcondition and chain ids are `finding_info.tags`.
- Chains and supply-chain findings are not class 2002 events; vulnerability events
  name their chains instead.

### Shared view

`report/findings.py` (`VulnFinding`, `vulnerability_findings`, `finding_path`) is
the one place that joins a vulnerability with its threat, chains, exploit
availability and in-image location. SARIF now uses its `finding_path` (moved there
from `sarif.py`, unchanged).

### CI templates (`integrations/`)

GitLab CI, Jenkins (Warnings NG `sarif()`), Azure DevOps (container job, SARIF as
`CodeAnalysisLogs`), each with a README. The Azure container needs
`--entrypoint "" --user 0:0` because Azure container jobs require no ENTRYPOINT and a
user that can run `groupadd`; checked locally against the image. The scan command of
each template is extracted and run against a small rootfs in
`tests/integrations/`.

## Out of scope / not verified here

- Upstream DefectDojo parser (`dojo/tools/startup_sbom/`): external repository.
- `gh attestation verify` against a real pushed image (needs a GitHub run with
  registry write access).
- A real keyless `--sign` (needs an interactive or CI OIDC identity).
- Dependency-Track VEX analysis states (the local instance had no vulnerability
  mirror, so it matched no vulnerabilities for the VEX to annotate).
- Live GitLab/Jenkins/Azure runs of the templates.
- Screenshots from real instances (the brief's acceptance asks for them; the
  maintainer can add them from the verification setup described in the user docs).
