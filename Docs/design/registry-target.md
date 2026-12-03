# Design note: `registry:` target (D1a)

Status: implemented. User documentation: [Scanning images from a registry](../registry-targets.md).

## Goal

Scan an image straight from an OCI registry, without a container engine, honouring
`--platform`, with the same read-only guarantees as `oci-archive:`: no execution, no
extraction, size and entry caps, temp files removed when the scan ends.

## Shape of the change

The registry is treated as one more *blob store* behind the code that already reads OCI
layouts. Nothing about manifest selection, config parsing or layer reading is duplicated.

| Piece | Where | What it does |
|---|---|---|
| `RegistryStore` | `sources/registry.py` | Implements the existing `oci.BlobStore` protocol (`has`, `blob`). `index.json` is the tag (a single manifest is wrapped in a one-entry index); `blobs/<alg>/<hex>` are fetched on demand. |
| `load_oci` | `sources/oci.py` (unchanged) | Index walking, platform selection, attestation skipping, config parsing, Windows refusal. |
| `Workspace.materialize` | `sources/compression.py` (unchanged) | Decompresses a verified layer once; the store then deletes the compressed copy. |
| `image_opened` | `sources/archive.py` (renamed from `_image_opened`, new `engine` label) | Builds the `LayeredTarRootFS`, `TargetInfo` and `ContainerInfo`. |
| `RegistryClient` | `sources/registry.py` | Distribution API calls, 401 challenge handling, token exchange, streamed downloads with digest and size checks. |
| `ImageReference` | `sources/registry.py` | Reference parsing with Docker Hub defaults, on top of the existing `IMAGE_REF_RE`. |
| `CredentialStore` | `sources/credentials.py` | Docker config and credential helpers. |
| `HttpClient.send` | `net.py` (was `_send`) | Gained `stream`, `data` (form posts) and `redirects`. |
| `ScopedOrigin`, `redirect_allowed` | `net.py` | The narrow network allowance (below). |
| `run_capture(stdin=...)` | `sources/engine.py` | Existing subprocess runner, now able to pass a small stdin (credential helpers). |

`open_target(..., offline=...)` refuses `registry:` when `--offline` is set; the pipeline
passes `ScanOptions.offline` through.

## Choices made

1. **Network scope is per client, never global.** `ALLOWED_HOSTS` stays a constant. A
   `registry:` pull builds its own `HttpClient` and calls `allow(ScopedOrigin(...))` for
   the registry (`/v2/` prefix, credentials allowed) and, after a challenge, for the exact
   token endpoint path. The client is closed before analysis starts, so the scan's
   vulnerability lookups never see these origins.
2. **Redirects only for content-addressed downloads.** Blobs and manifests fetched by digest
   may follow up to 5 redirects to any HTTPS host on port 443 or the registry's own port
   (S3, GCS, Cloudflare), never to a link-local, unspecified or multicast IP literal.
   Integrity comes from the digest check, not from the host. A tag fetch never follows a
   redirect. `Authorization` is dropped when a hop changes host. Private IP literals are
   allowed because on-prem registries (Harbor, Artifactory) often redirect to internal
   object storage.
3. **Token endpoint gets credentials only when it is "same site".** Same host, or a host
   under the registry's parent domain (`auth.docker.io` for `registry-1.docker.io`,
   `gitlab.com` for `registry.gitlab.com`). Otherwise an anonymous token is requested and a
   warning is recorded. The scope is always `repository:<name>:pull`; the challenge's
   scope (which might ask for push) is ignored.
4. **HTTPS only.** No `--insecure-registry` and no plain HTTP to localhost: the security
   model promises HTTPS with verification always on. Local test registries need a
   certificate, or can be copied to an OCI archive with `skopeo`.
5. **Credential lookup mirrors the Docker CLI**: `credHelpers`, then `credsStore`, then
   `auths`, first hit wins. When none knows the registry, `ecr-login`, `gcloud` or
   `acr-env` is tried for matching hosts, but only if the binary is installed, so users
   with those helpers need no config. Helper failures fall back to anonymous with a
   warning; helper stderr is never shown (a broken helper could echo a secret).
   `DOCKER_CONFIG` is honoured; podman's `auth.json` is not read (out of scope).
6. **Verification.** Each download is hashed while it streams and compared with its
   digest (sha256 or sha512). Descriptor sizes are enforced exactly; a descriptor larger
   than the remaining byte budget, or than 16 MiB for a manifest or config, is refused
   before any byte is fetched. A `Docker-Content-Digest` header that disagrees with the
   bytes of a tag is an error.
7. **Disk use.** Compressed layers are decompressed once and the verified compressed copy
   is deleted, so peak disk use is roughly the uncompressed image plus one compressed
   layer. Both the download and the decompressed bytes are charged to the scan's byte
   budget (`max_bytes`, 64 GiB by default).
8. **Retries.** The existing `HttpClient` retry loop handles 429/5xx with `Retry-After`. A
   401 triggers one re-authentication per request, which also covers tokens that expire
   during a long pull.
9. **Report.** No schema change: `TargetInfo.kind` is `"registry"`, `TargetInfo.digest` is
   the selected platform manifest digest, `ContainerInfo.engine` is `"registry"` and
   `ContainerInfo.image` is the canonical reference (`docker.io/library/alpine:3.20`).

## Not done

* The TUI target picker and the MCP `scan_target` tool do not offer `registry:` (the MCP
  tool deliberately excludes network-reaching and engine schemes).
* No cross-scan blob cache: every scan downloads again. D1b (result cache by digest) is the
  natural place for that.
* Layers are downloaded one after another.

## Tests

`tests/sources/fakeregistry.py` is an in-process registry over real TLS (a throwaway CA
made with `cryptography`; the client trusts it through an injected transport, so TLS
verification stays on). `tests/sources/test_registry.py` covers anonymous and token auth,
config and helper credentials, identity tokens, Basic auth, multi-arch index with platform
selection, digest-pinned references, digest/size/advertised-digest mismatches, oversized
and short layers, decompression bombs, lying descriptor sizes, same-host and cross-host
redirects (credentials stripped), refused redirects (link-local, HTTP, other port, loops,
redirected tags), 401/403/404/418/429/5xx, hostile tokens and realms, hostile manifests,
Windows images and reference parsing. `tests/sources/test_credentials.py` and
`tests/test_net.py` cover the credential store and the network policy on their own.

Verified against real registries on 2026-12-03: `registry:alpine:3.20 --platform
linux/arm64` (Docker Hub, anonymous token, Cloudflare blob redirects),
`gcr.io/distroless/static-debian12`, `quay.io/prometheus/busybox` and
`ghcr.io/linuxcontainers/alpine`.
