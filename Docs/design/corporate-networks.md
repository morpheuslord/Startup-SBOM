# Design note: corporate networks and air gaps (B7)

Status: implemented. User documentation: `Docs/corporate-networks.md`.

## What was there

- `net.HttpClient` builds one `httpx.Client(verify=True)` with the default
  `trust_env=True`, so `HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` already worked, and httpx
  0.28 also honours `SSL_CERT_FILE`/`SSL_CERT_DIR` for `verify=True`. Nothing tested or
  documented either.
- `db update` cached only KEV and EPSS (Arch with an unused flag). Offline OSV matching
  worked only for `(ecosystem, name, version)` triples an earlier online scan had
  already asked about; a new image scanned offline had no OSV coverage.
- The allow-list lived in two loose sets; `SECURITY.md` listed hosts by hand and had
  already drifted (the intel hosts were missing).

## Choices

1. **One structured allow-list.** `net.ENDPOINTS` holds `AllowedEndpoint(host, purpose,
   enabled_by, paths)`. `ALLOWED_HOSTS` and `ALLOWED_PATH_PREFIXES` are derived from it,
   so existing callers and other branches that add a host keep working (adding to
   `ENDPOINTS` is now the right way). `startup-sbom net hosts [--json|--markdown]`
   prints it and a test fails when the generated block in `SECURITY.md` differs from
   `--markdown` output.
2. **TLS trust, never TLS off.** `TlsTrust(ca_bundle, system)`:
   `--ca-bundle`/`STARTUP_SBOM_CA_BUNDLE` replaces the roots (pip/requests semantics,
   predictable for auditors); `--system-trust`/`STARTUP_SBOM_SYSTEM_TRUST` uses
   `truststore` (new `system-trust` extra; already in the lock as a transitive
   dependency) and adds a given bundle on top. The resulting context is asserted to
   have `CERT_REQUIRED` and hostname checks. There is no field that could disable
   verification, and a test pins that. Flags exist on `scan` and `db update`; the env
   vars reach every `HttpClient`, including `intel`.
3. **Proxy tests without the internet.** `tests/tlsproxy.py` is a local CONNECT proxy
   that intercepts TLS with its own CA, like mitmproxy or a corporate gateway. Tests
   prove: the proxy is used; an untrusted inspection CA is refused before any request
   bytes go through; `--ca-bundle`, the env var, `SSL_CERT_FILE` and `--system-trust`
   with a bundle each make it work; non-allow-listed URLs never reach the proxy;
   `NO_PROXY` routes a host direct (checked on httpx's transport map, not by dialling).
4. **Offline OSV = bulk exports.** `db update --osv` streams OSV's `all.zip` per base
   ecosystem into the ordinary HTTP cache (new `HttpClient.download`, streamed to disk
   with a 4 GiB cap and ETag revalidation; normal responses are now also size-capped
   while streaming instead of after buffering). `vulns/osvmirror.OsvMirror` indexes an
   export once (package name -> zip members, cached as JSON keyed by the export's ETag
   so an imported index is reused) and, offline only, answers what `/v1/querybatch` would:
   same package name normalisation, ecosystem equal or a `:`-stream of it, withdrawn
   records skipped, version checked with the existing `entry_affects`. Offline, the
   mirror wins over older cached query answers. Online scans never read or download it.
   Verified against the live API: an online scan and an offline scan from an imported
   bundle produced identical vulnerability and threat lists (Debian 13 + PyPI image,
   231 matches; Alpine image, 28 matches).
5. **EOL offline.** `db update --eol` caches every endoflife.date product document;
   offline lookups fall back to the matching release inside it.
6. **Bundle format.** `tar` + zstd (the `backports.zstd` dependency already exists).
   `manifest.json` first, then `cache/<path>` files. The exporter carries **every cache
   tree except `intel/`** (third-party article text), so anything another feature caches
   through `HttpClient` (vendor VEX from B2, NVD, Arch, past OSV answers) travels without
   changes; cache metadata now records a `source` so the manifest can count per source.
   Import is written for hostile input: streaming read, manifest must come first and is
   validated (format, version, safe relative names, sizes, digests, caps), every member
   must be a listed regular file with the right size and SHA-256, files are staged under
   the cache and moved into place only after everything verified. `--sha256` pins the
   archive digest. Errors are `BundleError` (a `TargetError`, exit code 2).
7. **Signing.** The bundle itself is not signed by the tool: the daily workflow attests it
   with `actions/attest` (Sigstore, the pin reused from `release.yml`) and pushes the
   Sigstore bundle next to it in the OCI artifact, so `gh attestation verify --bundle`
   works offline. Adding in-tool Sigstore verification would mean a heavy new dependency
   and trust-root handling; left for later if users ask.
8. **Publishing.** `.github/workflows/intel-bundle.yml` runs daily, refuses to publish if a
   core feed failed, round-trips the bundle through `db import` before publishing, and
   pushes `ghcr.io/<owner>/startup-sbom-intel:<date>` plus `:latest` with
   `oras-project/setup-oras` (SHA-pinned v2.0.4, which installs a checksum-verified oras).
   The `org.opencontainers.image.created` annotation must be an RFC 3339 date-time (oras
   rejects a bare date), so it carries the build timestamp while the tag stays the date.
9. **Redistribution.** Checked per dataset and recorded in `NOTICE.md`. Chainguard/Wolfi
   (CC BY-NC-ND) and Alpaquita (licence not confirmed) are excluded from the published
   bundle (`REDISTRIBUTABLE` in `osvmirror.py`); the Arch tracker (no published terms)
   is not fetched for it. EPSS has no formal licence, only a free-use statement with an
   attribution request; it is included with attribution. **Maintainer follow-up:** confirm
   EPSS redistribution with the FIRST EPSS SIG, and Alpaquita's licence with BellSoft.

## Not done

- No in-tool Sigstore verification of bundles (see 7).
- `db update --osv all` downloads about 3 GB; there is no per-ecosystem delta update.
- `HttpClient.download` does not resume partial downloads.
