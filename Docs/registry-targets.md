# Scanning images from a registry

`registry:<ref>` pulls an image straight from a container registry over HTTPS and scans it. No Docker, podman or containerd is needed, and nothing from the image is ever run, mounted or unpacked onto disk as a directory tree.

```bash
# Docker Hub short names work the way `docker pull` reads them
startup-sbom scan registry:alpine:3.20 -f json

# Any OCI registry, any platform of a multi-arch image
startup-sbom scan registry:ghcr.io/org/app:1.4 --platform linux/arm64 -f html -o out/

# Pin the exact image by digest (recommended in CI)
startup-sbom scan registry:registry.example.com:5000/team/api@sha256:4f1c...e9 -f sarif
```

## References

The part after `registry:` follows the usual image reference grammar, `[registry[:port]/]repository[:tag][@digest]`:

| You write | Pulled from |
|---|---|
| `alpine` | `registry-1.docker.io`, `library/alpine:latest` |
| `bitnami/nginx:1.27` | `registry-1.docker.io`, `bitnami/nginx:1.27` |
| `ghcr.io/org/app:1.0` | `ghcr.io`, `org/app:1.0` |
| `localhost:5000/app` | `localhost:5000`, `app:latest` |
| `quay.io/org/app@sha256:…` | `quay.io`, that exact manifest |

The first path component counts as a registry host when it contains a `.` or a `:`, or is `localhost`. Repository names must be lower case. Only `sha256` and `sha512` digests are accepted.

A bare `alpine` (without `registry:`) is never pulled: Startup-SBOM does not touch the network for a target unless you ask for it with the scheme.

## Platforms

For a multi-arch image (an OCI index or Docker manifest list), `--platform` picks the manifest, e.g. `linux/arm64`, `linux/arm/v7` or just `arm64`. Without it the host's architecture is used, as `docker pull` does. If the requested platform is missing the scan stops and lists the platforms the image has. Attestation manifests (BuildKit provenance and SBOM entries) are skipped.

The report's `metadata.target.digest` is the digest of the chosen platform manifest, and `container.image` is the canonical reference that was pulled (for example `docker.io/library/alpine:3.20`).

## Authentication

Public images need nothing: anonymous token requests are made automatically (this is how Docker Hub, GHCR, Quay and GCR serve public images).

For private images Startup-SBOM reads the same credentials `docker pull` uses, from `$DOCKER_CONFIG/config.json` (default `~/.docker/config.json`), in this order:

1. `credHelpers["<registry>"]`, a per-registry credential helper;
2. `credsStore`, the default credential helper (for example `desktop`, `osxkeychain`, `pass`, `secretservice`, `wincred`);
3. `auths["<registry>"]`, credentials saved by `docker login` (`auth`, `username`/`password` or `identitytoken`).

If none of these knows the registry, the matching helper is tried when it is installed: `docker-credential-ecr-login` for Amazon ECR (`<account>.dkr.ecr.<region>.amazonaws.com`), `docker-credential-gcloud` for `gcr.io`, `*.gcr.io` and `*-docker.pkg.dev`, and `docker-credential-acr-env` for `*.azurecr.io`.

Credential helpers are run as `docker-credential-<name> get` with the registry address on stdin, an absolute path, a 30-second timeout and a 64 KiB output cap. A helper that fails or has no entry means an anonymous pull; the scan reports a warning, never the helper's output. Identity tokens (OAuth2 refresh tokens, used by Azure) are exchanged at the registry's token endpoint for a pull-only access token.

The token scope requested is always `repository:<name>:pull`, whatever the registry's challenge suggests. Your username and password go to the registry, and to its token service only when that host is the registry itself or sits under the registry's parent domain (`auth.docker.io` for `registry-1.docker.io`, `gitlab.com` for `registry.gitlab.com`); otherwise only an anonymous token is requested and a warning says so.

## What is checked

* Every manifest, index, config and layer is checked against its digest while it streams, and against the size in its descriptor. A mismatch stops the scan. A `Docker-Content-Digest` header that disagrees with the content of a tag also stops it.
* Manifests and configs are capped at 16 MiB. Layers count against the scan's byte budget (64 GiB by default), as compressed downloads and again when decompressed, so a decompression bomb fails fast.
* Compressed layers (gzip, zstd, xz, bzip2) are decompressed once into a private temporary directory, the compressed copy is deleted, and the layer is read in place through the same tar VFS as `oci-archive:`. The whole directory is removed when the scan ends, also on errors.
* Docker schema 1 manifests and Windows images are refused.
* HTTP 429 and 5xx answers are retried with backoff (honouring `Retry-After`, capped at 60 s); 401 triggers one token exchange; 403 and 404 stop with a message that says what was missing.

## Network scope

`registry:` is the only target that needs the network, so `--offline` refuses it. The pull uses its own HTTP client, closed before analysis starts, that may reach only:

* the registry host and port from the reference, below `/v2/`;
* the exact token endpoint path the registry names in its `WWW-Authenticate` challenge (HTTPS, port 443 or the registry's port);
* storage hosts the registry redirects a digest-addressed download to (S3, GCS, a CDN): HTTPS only, port 443 or the registry's port, never a link-local, unspecified or multicast IP literal, at most five hops. The `Authorization` header is dropped whenever a redirect changes host. The content is still checked against its digest.

Plain-HTTP registries are not supported and TLS verification cannot be turned off. For a local test registry, give it a certificate (for example from `mkcert`) or copy the image into an OCI archive with `skopeo copy` and scan `oci-archive:`. Proxy settings come from the usual `HTTPS_PROXY` / `NO_PROXY` environment variables.

See [SECURITY.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md) items 4 to 7 for the formal guarantees.
