# Corporate networks and air gaps

Startup-SBOM only talks HTTPS, only to a fixed allow-list, and never turns certificate
verification off. This page covers what to open in a firewall, how to run behind a proxy
(including TLS-inspecting ones), and how to scan with no network at all.

## What the tool connects to

```sh
startup-sbom net hosts          # readable list
startup-sbom net hosts --json   # for firewall automation
```

Every row has the host, the allowed path prefix (most hosts allow any path; shared code
hosts such as `raw.githubusercontent.com` only fixed paths), why the tool goes there and
which command or flag causes it. The list is the same data the HTTP client enforces, and
the table in `SECURITY.md` is generated from it. Destinations you name yourself are
allowed only for that one command, never globally: a `registry:<ref>` scan may also reach
that registry (below `/v2/`), the token endpoint it advertises, and the storage hosts it
redirects digest-verified downloads to. A default `scan` needs `api.osv.dev`,
`www.cisa.gov`, `epss.empiricalsecurity.com` (falling back to `api.first.org`) and
`endoflife.date`; everything else is opt-in.

## Proxies

The standard variables work: `HTTPS_PROXY` (or `ALL_PROXY`) and `NO_PROXY`.

```sh
export HTTPS_PROXY=http://proxy.corp.example:3128
export NO_PROXY=internal.corp.example
startup-sbom scan dir:/srv/rootfs
```

The allow-list is checked before the proxy sees anything, so the proxy is only ever
asked to `CONNECT` to allow-listed hosts on port 443.

## TLS-inspecting proxies and private CAs

An inspecting proxy re-signs server certificates with a corporate CA. Tell the tool to
trust that CA in one of these ways:

| How | Effect |
|---|---|
| `--ca-bundle PATH` or `STARTUP_SBOM_CA_BUNDLE=PATH` | Trust exactly the CAs in that PEM file (like `REQUESTS_CA_BUNDLE`). Put the public roots in it too if some traffic is not inspected |
| `--system-trust` or `STARTUP_SBOM_SYSTEM_TRUST=1` | Use the operating system's trust store (macOS Keychain, Windows store, Linux system bundle), where IT usually installs the corporate CA. Needs `pip install 'startup-sbom[system-trust]'`. Combined with `--ca-bundle`, that file is added on top |
| `SSL_CERT_FILE` / `SSL_CERT_DIR` | Honoured when neither option above is set |
| nothing | certifi's Mozilla bundle |

`--ca-bundle` and `--system-trust` are accepted by `scan` and `db update`; the
environment variables apply to every command, including `intel`. A missing or unreadable
bundle stops the command with exit code 2 before any work starts. There is no option to
skip verification, by design.

## Offline and air-gapped scans

`--offline` never opens a socket. Everything comes from the cache
(`STARTUP_SBOM_CACHE_DIR`, default the platform cache directory), and any gap is reported
as a coverage limitation.

### Fill the cache on a connected machine

```sh
startup-sbom db update --osv redistributable --eol
```

- `--osv` mirrors OSV's bulk exports (`all.zip` per ecosystem) so offline scans can match
  **any** package, not only ones seen in earlier online scans. Pass a comma list
  (`--osv Debian,PyPI`), `redistributable` (every ecosystem whose licence allows sharing,
  see `NOTICE.md`) or `all` (adds Chainguard, Wolfi and Alpaquita for your own use).
  Sizes vary from 4 MB (crates.io) to 900 MB (Ubuntu); the redistributable set is about
  1.5 GB.
- `--eol` caches every endoflife.date product, so the end-of-life check works for any
  release.
- `--arch` adds the Arch Linux tracker.
- Vendor VEX (Red Hat, SUSE) is refreshed by default (`--no-vendor-vex` to skip): the
  indexes plus every VEX document your earlier online scans fetched. Scan a
  representative image online once before exporting so the documents you need travel
  in the bundle.

Offline, a cached export answers the same way `api.osv.dev` would: the package is looked
up by name, the record's ecosystem must match, and the installed version is checked
against the record's ranges with the same version comparison the online path uses.

### Move it with a bundle

```sh
# connected side
startup-sbom db export --bundle intel.tar.zst
sha256sum intel.tar.zst

# air-gapped side
startup-sbom db import intel.tar.zst --sha256 <digest from the other side>
startup-sbom db status
startup-sbom scan docker-archive:image.tar --offline
```

The bundle is a zstd tarball with a manifest (creation time, per-source counts and a
SHA-256 for each file) followed by the cache files. Everything in the cache travels
except `intel/` article text, so new cached sources (vendor VEX, for example) are
included without changes. `db import` checks every file name, size and digest, writes
only below the cache directory and commits nothing if any check fails (exit code 2).

### The published daily bundle

A scheduled workflow builds the redistributable bundle every day, attests it with
Sigstore and publishes it to GHCR:

```sh
oras pull ghcr.io/morpheuslord/startup-sbom-intel:latest
gh attestation verify intel.tar.zst -R morpheuslord/Startup-SBOM \
  --bundle intel.tar.zst.sigstore.json
startup-sbom db import intel.tar.zst
```

Dated tags (`:YYYY-MM-DD`) are kept for reproducible scans. The artifact's
`org.opencontainers.image.created` annotation records when the bundle was built (UTC,
RFC 3339), and `dev.startup-sbom.bundle.sha256` its digest, for `db import --sha256`.
The data's licences and attribution are in `NOTICE.md`.

### In a container with no network

```sh
docker run --rm --network none --read-only --tmpfs /tmp \
  -v intel-cache:/cache -v "$PWD:/in:ro" \
  ghcr.io/morpheuslord/startup-sbom db import /in/intel.tar.zst

docker run --rm --network none --read-only --tmpfs /tmp \
  -v intel-cache:/cache:ro -v "$PWD:/in:ro" -v "$PWD/out:/out" \
  ghcr.io/morpheuslord/startup-sbom scan docker-archive:/in/image.tar --offline -o /out
```

The second run only reads the cache, so it can be mounted read-only.
