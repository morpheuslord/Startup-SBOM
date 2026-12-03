# Dependency-Track

[Dependency-Track](https://dependencytrack.org/) keeps SBOMs per project version and
re-checks them against its own vulnerability sources. Startup-SBOM feeds it the
CycloneDX SBOM (`-f cyclonedx`) and, optionally, the CycloneDX VEX (`-f cdx-vex`) with
its reachability-based analysis.

## With `startup-sbom upload dtrack`

```bash
startup-sbom scan docker-archive:image.tar -f cyclonedx -f cdx-vex -o out
export DTRACK_API_KEY=odt_...            # from a Dependency-Track team
startup-sbom upload dtrack --url https://dtrack.example.com \
  --project shop-api --version 1.4.2 \
  --bom out/sbom.cdx.json --vex out/vex.cdx.json
```

What it does:

1. `PUT /api/v1/bom` with the base64 SBOM, the project name and version, and
   `autoCreate` (on by default; `--no-auto-create` requires the project to exist).
2. When a VEX is given, or with `--wait`: polls `GET /api/v1/event/token/{token}`
   until Dependency-Track has processed the BOM (`--timeout`, default 300 s). A VEX
   can only be applied to components Dependency-Track already knows.
3. `PUT /api/v1/vex` with the base64 VEX.

| Option | Default | Meaning |
|---|---|---|
| `--url` | required | API base URL, `https://` only; any port; a path prefix is kept (`https://host/dtrack`) |
| `--project`, `--version` | required | project name and version (1-255 printable characters) |
| `--bom` | `startup-sbom-out/sbom.cdx.json` | the CycloneDX SBOM to upload |
| `--vex` | none | CycloneDX VEX applied after the BOM is processed |
| `--auto-create/--no-auto-create` | auto-create | create the project when it does not exist |
| `--wait` | off | wait for processing even without a VEX |
| `--timeout` | 300 | seconds to wait for processing |

The API key's team needs **BOM_UPLOAD**, plus **PROJECT_CREATION_UPLOAD** to create
projects and **VULNERABILITY_ANALYSIS** to upload VEX. Refusals are explained: 401
points at `DTRACK_API_KEY`, 403 names the missing permission, 404 means the project
does not exist.

Exit codes: 0 uploaded; 2 for local problems found before anything is sent (bad URL,
no API key, unreadable or non-CycloneDX file, invalid project name); 3 when the
server refuses or cannot be reached.

### Security

- The `--url` host is allowed for that one command's HTTP client only; scans never
  talk to it. HTTPS is required and TLS is always verified (point `SSL_CERT_FILE` at
  your CA bundle for a private CA).
- The API key is read from `DTRACK_API_KEY`, never from the command line (where it
  would show up in process lists and shell history). It is sent only in the
  `X-Api-Key` header and only to the `--url` origin; the HTTP client refuses to send
  that header anywhere else.
- Redirects are not followed. See [SECURITY.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md) item 6.

## With curl

The same two calls without Startup-SBOM:

```bash
curl -fsS -X PUT "https://dtrack.example.com/api/v1/bom" \
  -H "X-Api-Key: $DTRACK_API_KEY" -H "Content-Type: application/json" \
  --data @- <<EOF
{"projectName": "shop-api", "projectVersion": "1.4.2", "autoCreate": true,
 "bom": "$(base64 -w0 out/sbom.cdx.json)"}
EOF

curl -fsS -X PUT "https://dtrack.example.com/api/v1/vex" \
  -H "X-Api-Key: $DTRACK_API_KEY" -H "Content-Type: application/json" \
  --data "{\"projectName\": \"shop-api\", \"projectVersion\": \"1.4.2\", \"vex\": \"$(base64 -w0 out/vex.cdx.json)\"}"
```

## What shows up

- The project is created with the classifier from the SBOM's root component
  (`CONTAINER` for images, `OPERATING_SYSTEM` for root filesystems).
- Every package becomes a component with its purl, CPEs, licence and supplier.
- Each component's **Properties** tab lists the `startup-sbom:*` properties
  (architecture, install time, package database location, file count, ...) and any
  `package:*` properties carried over from a bring-your-own SBOM, plus the
  `aquasecurity:trivy:*` source properties that other tools rely on.
- The VEX sets Dependency-Track's analysis state for vulnerabilities it has matched
  itself: `under_investigation` for installed-only matches, `not_affected` only when
  you opted in with `--vex-unreachable-not-affected`, and so on (see [Outputs](outputs.md)).

## Verified against

Dependency-Track 4.14.7 (`dependencytrack/apiserver`, behind a TLS proxy): a
Red Hat UBI 9 image scan created the project (classifier `CONTAINER`) with 205
components, each carrying its `startup-sbom:*` properties, and the VEX upload was
accepted after BOM processing. That instance had no vulnerability feeds mirrored, so
the VEX analysis states themselves were not observed.
