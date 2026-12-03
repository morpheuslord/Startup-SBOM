# Security Policy

Startup-SBOM is a security tool: it is pointed at root filesystems and container
images that may have been built or modified by an attacker. Version 2 was rewritten
around that assumption. This document covers which versions are supported, how to
report a vulnerability, and the security model the tool guarantees.

## Supported versions

| Version | Supported |
|---|---|
| 2.x (`startup-sbom` on PyPI, `ghcr.io/morpheuslord/startup-sbom`) | Yes. Fixes ship in the latest 2.x release |
| 1.x / `release-1` (`main.py`, `sbom_manager/`) | **No.** Known critical issues (host filesystem modification, arbitrary directory deletion, execution of target binaries as root). Do not run it; upgrade to 2.x |

Within 2.x, the previous minor release keeps getting security fixes for 90 days after
the next minor ships. The [support and stability policy](Docs/support.md) has the details:
what counts as a breaking change, how deprecations work and how the report schema is
versioned.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

1. **Preferred:** GitHub private vulnerability reporting:
   [Security → Report a vulnerability](https://github.com/morpheuslord/Startup-SBOM/security/advisories/new).
2. Alternatively, email [chiranjeevi.naidu@proton.me](mailto:chiranjeevi.naidu@proton.me).

Please include:

- the affected version (`startup-sbom version`) and how it was installed (PyPI, container, Action);
- the target type (`dir:`, `tar:`, `docker-archive:`, ...) and, if possible, a minimal
  crafted rootfs or archive that reproduces the issue (please avoid sending real system
  images that contain secrets);
- the impact you observed or expect.

We aim to acknowledge reports within **48 hours** and to agree on a disclosure timeline
with you, normally within 90 days. Fixes are released as a new 2.x version with a
GitHub Security Advisory (and a CVE where appropriate). Reporters are credited unless
they ask not to be.

## Security model

### What the tool guarantees

The scanned target (directory, archive, image or container) is **untrusted input**.

1. **No execution in the default static mode.** With `--mode static` (the default)
   nothing from the target is ever executed. In every mode the tool never mounts,
   `chroot`s, uses `sudo`, or runs `systemd-analyze` inside the target. Boot timing
   comes only from a file you supply with `--boot-timing` (or the live host in `host:`
   mode). Execution in the opt-in chroot mode is covered by item 10.
2. **Never writes to the target.** Reports (and `diff` / `policy check` output) are
   written atomically, only into the output directory you choose with `-o/--output`. Fix
   artifacts (`-f fixes`: systemd drop-ins, an Ansible playbook, Dockerfile lines) are
   files in that directory too; the tool never applies them and runs no `systemctl`,
   `ansible` or `docker` command to do so. Besides the output directory the tool writes
   only below its cache directory (`STARTUP_SBOM_CACHE_DIR`, by default the per-user
   cache such as `~/.cache/startup-sbom`): `http/` (cached feed and advisory responses),
   `intel/` (prefetched intelligence) and, only with `scan --result-cache`, `results/`
   (native reports of earlier scans of archives and images, owner-only files in
   owner-only directories, pruned after 30 days unused or beyond 512 entries).
3. **Root-confined reads.** Every target path is resolved component by component inside
   the target root: absolute and relative symlinks are re-rooted at the image root,
   symlink chains have a hop budget, files are opened with `O_NOFOLLOW | O_NONBLOCK`,
   only regular files are read (FIFOs, devices and sockets are refused), and reads are
   size-capped. A symlink in the target cannot make the tool read a host file.
4. **No archive extraction.** `tar:`, `docker-archive:`, `oci-archive:` and `registry:`
   inputs are read in place through a read-only virtual filesystem with size and entry
   caps. Layer whiteouts are applied in memory. `registry:` layers are streamed into a
   private, size-capped temporary directory, every manifest, config and layer is checked
   against its digest and descriptor size, and the directory is deleted when the scan ends.
5. **Restricted subprocesses.** The only external programs ever started are container
   engines (`docker`, `podman`, `nerdctl`) for the `docker:` / `podman:` / `nerdctl:`
   schemes, the host's own `systemd-analyze blame` for boot timing in `host:` mode, and
   bubblewrap (`bwrap`) in chroot mode (item 10), and, for `registry:` targets, Docker
   credential helpers (`docker-credential-<name> get`): the ones your Docker config names
   in `credHelpers` / `credsStore`, or `docker-credential-ecr-login`, `-gcloud` and
   `-acr-env` for Amazon ECR, Google and Azure registries when the config names none and
   the helper is installed. They are run with absolute paths from `PATH` lookup, argv
   lists (never a shell) and timeouts; container engines additionally get validated image
   references, `--` before user input and checked exit codes, and exports stream to a
   size-capped temporary file. Credential helpers get a validated name
   (`[A-Za-z0-9][A-Za-z0-9._-]*`), only the registry address on stdin, a 30 s timeout and
   a 64 KiB output cap; their stderr is never shown and a failure means an anonymous pull.
6. **Network allow-list.** HTTP is HTTPS-only (port 443) with TLS verification always on,
   explicit timeouts and bounded retries, and only to the hosts below; hosts that anyone
   can publish on are further restricted to fixed paths. `startup-sbom net hosts [--json]`
   prints the same list for firewall and proxy teams.

   <!-- BEGIN net-hosts: generated by `startup-sbom net hosts --markdown`; do not edit -->
   | Host (HTTPS, port 443) | Paths | Purpose | Enabled by |
   |---|---|---|---|
   | `api.osv.dev` | any | OSV vulnerability queries and records | scan (default --sources osv) |
   | `osv-vulnerabilities.storage.googleapis.com` | any | OSV bulk exports for the offline mirror | db update --osv |
   | `www.cisa.gov` | any | CISA Known Exploited Vulnerabilities catalog | scan (default; off with --no-kev), db update |
   | `epss.empiricalsecurity.com` | any | EPSS daily score file | scan (default; off with --no-epss), db update |
   | `api.first.org` | any | EPSS API fallback when the daily file is unavailable | scan (default; off with --no-epss) |
   | `endoflife.date` | any | Distribution end-of-life dates | scan (default; off with --no-eol), db update --eol |
   | `security.archlinux.org` | any | Arch Linux security tracker (Arch targets only) | scan (default --sources arch), db update --arch |
   | `security.access.redhat.com` | `/data/csaf/v2/vex/` | Red Hat CSAF VEX index and documents | scan (Red Hat family targets; off with --no-vendor-vex), db update |
   | `ftp.suse.com` | `/pub/projects/security/csaf-vex/` | SUSE CSAF VEX index and documents | scan (SUSE family targets; off with --no-vendor-vex), db update |
   | `services.nvd.nist.gov` | any | NVD CVE API (CPE matching and intel) | scan --sources nvd, --prefetch-intel, intel |
   | `cveawg.mitre.org` | any | CVE records (CVE Services) | --prefetch-intel, intel |
   | `ubuntu.com` | any | Ubuntu CVE records | --prefetch-intel, intel |
   | `access.redhat.com` | any | Red Hat CVE records | --prefetch-intel, intel |
   | `api.github.com` | any | GitHub security advisories | --prefetch-intel, intel |
   | `raw.githubusercontent.com` | `/rapid7/metasploit-framework/master/db/modules_metadata_base.json` | Metasploit module index | --prefetch-intel, intel |
   | `raw.githubusercontent.com` | `/projectdiscovery/nuclei-templates/main/cves.json` | Nuclei template CVE index | --prefetch-intel, intel |
   | `raw.githubusercontent.com` | `/nomi-sec/PoC-in-GitHub/master/` | PoC-in-GitHub records | --prefetch-intel, intel |
   | `gitlab.com` | `/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | Exploit-DB index | --prefetch-intel, intel |
   <!-- END net-hosts -->

   Only package names/versions and vulnerability identifiers are sent, never file contents.
   The opt-in AI features talk to the LLM provider you configure instead (item 11).

   Vendor VEX (`--vendor-vex`, on by default for RHEL, Rocky Linux, AlmaLinux, SLES and
   openSUSE; off with `--no-vendor-vex`): VEX requests are plain GETs of the public index
   (`changes.csv`) and of one public document per matched CVE; nothing about the scanned
   system is sent beyond which CVE documents are fetched. Operator VEX files given with
   `--vex` are read from the local disk (size-capped, parsed as untrusted JSON) and the
   report names them by file name and SHA-256, never by host path.

   **Per-command allowances.** These never join the global list: they are added to one
   HTTP client for one command (`HttpClient.allow`) and gone when it closes.
   A `registry:<ref>` target allows, for that pull only and on a separate
   HTTP client that is closed before analysis starts: HTTPS to the registry host and port
   named in the target, below `/v2/` only; the exact token endpoint path that registry
   advertises in its `WWW-Authenticate` challenge (HTTPS, port 443 or the registry's
   port); and redirects of digest-addressed downloads (blobs and manifests by digest) to
   the storage host the registry chooses (HTTPS, port 443 or the registry's port, never a
   link-local, unspecified or multicast IP literal, at most 5 hops), whose content is
   then verified against the digest. Requests are GET only, apart from the OAuth2 refresh
   token POST to the token endpoint, and the token scope is always `pull`. Registry
   credentials go to the registry, and to its token endpoint only when that host is the
   registry host or under the registry's parent domain (`auth.docker.io` for
   `registry-1.docker.io`); they are dropped on any redirect to another host and never
   logged. Plain-HTTP registries are not supported.
   Two more opt-in commands reach further, and only when you ask for them:
   - `startup-sbom upload dtrack --url URL` sends the SBOM (and VEX) you point it at to
     that one Dependency-Track server. The URL must be `https://` (any port), TLS is
     verified, and the origin (and the URL's base path) is allowed for that command's
     client only, like a registry, never for a scan. The API key is read from
     `DTRACK_API_KEY` and sent only in the `X-Api-Key` header to that origin; it is
     dropped on any redirect to another host.
   - `scan --sign` (optional `sign` extra) signs the SBOM/VEX files keyless through
     sigstore-python, which contacts Sigstore's public-good instance:
     `tuf-repo-cdn.sigstore.dev`, `fulcio.sigstore.dev`, `rekor.sigstore.dev`,
     `timestamp.sigstore.dev` and, for the interactive sign-in only,
     `oauth2.sigstore.dev`. It sends the files' SHA-256 digests and your OIDC identity
     token; the signing certificate and log entry, which record that identity, are
     public. The bundle is written next to each file as `<file>.sigstore.json`.

   Proxies come from the standard `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` variables; the
   allow-list is checked before the proxy is involved. Behind a TLS-inspecting proxy, add
   its CA with `--ca-bundle PATH` / `STARTUP_SBOM_CA_BUNDLE` (exactly the CAs in that PEM
   file), `--system-trust` / `STARTUP_SBOM_SYSTEM_TRUST=1` (the operating system's trust
   store, `system-trust` extra), or `SSL_CERT_FILE`. There is deliberately no option to
   turn certificate verification off.
7. **Offline mode.** With `--offline` no socket is opened at all (a `registry:` target is
   refused); data comes only from the local cache (populate it with `startup-sbom db update`, inspect it with
   `startup-sbom db status`). Missing data is reported as a coverage limitation, never as
   "no vulnerabilities". For air gaps, `db update --osv ... --eol` mirrors OSV bulk exports
   and end-of-life data, `db export --bundle FILE` packs the cache into one archive (the
   only file it writes is the one you name) and `db import FILE` loads it on the offline
   machine; the bundle carries every cached feed, vendor VEX indexes and documents
   included. Import treats the bundle as untrusted: it accepts only regular files with
   plain relative names listed in the bundle's manifest, checks every size and SHA-256
   (and the whole archive against `--sha256` when given), writes only below the cache
   directory, and commits nothing unless the whole bundle verifies. The published daily
   bundle is attested with Sigstore; verify it with
   `gh attestation verify intel.tar.zst -R morpheuslord/Startup-SBOM` before import.
8. **No secret leakage.** Container environment variable *values* are never stored (only
   key names, with secret-looking keys flagged). `NVD_API_KEY` travels only in an HTTP
   header and is never logged or written to reports. Reports do not contain the scanning
   host's identity.
9. **Safe output.** Untrusted strings are escaped for the console, Markdown, HTML, DOT,
   Mermaid and SARIF; the HTML report is self-contained (no remote scripts). The live
   dashboard and the TUI sanitise every string and render it as plain text, never markup.
   The `diff` Markdown meant for PR comments is escaped the same way (no HTML, no
   `@mentions`). Policy and exception files (`--policy`, `--exceptions`) are size-capped
   and parsed with a YAML safe loader that also refuses anchors and aliases; they are
   data, never code.
10. **Sandboxed execution in chroot mode.** With `--mode chroot` or `--mode auto`, the
    target's own dynamic loader (`ld.so --list`), `systemctl --root=/ list-unit-files`
    and package manager query (`dpkg-query`, `rpm -qa`, `apk info`, `pacman -Q`) are run
    to confirm static results, and only inside a bubblewrap sandbox:
    - a new user namespace, running as `nobody` (uid/gid 65534) with every capability
      dropped and `no_new_privs`, so setuid bits and file capabilities are inert;
    - all namespaces unshared (`--unshare-all`): no network, own pid/ipc/uts/cgroup;
      nested user namespaces disabled (`--disable-userns`);
    - the target root mounted read-only at `/`, a fresh `/proc`, a minimal `/dev`, small
      private tmpfs mounts at `/tmp` and `/run`; no host path is visible;
    - a cleared environment, `--new-session` (no terminal input injection),
      `--die-with-parent`, stdin `/dev/null`;
    - resource limits (30 s CPU, 2 GiB address space, 16 MiB file size, no core
      dumps), a wall-clock timeout per command with process-group kill, and stdout /
      stderr caps (4 MiB / 64 KiB) enforced while streaming;
    - a self-test that proves the sandboxed program runs as `nobody` before any probe.

    Chroot mode runs only for directory targets (`dir:`, `host:`) whose CPU architecture
    matches a Linux host with `bwrap` and unprivileged user namespaces. Images and
    archives are never extracted, so they are always analysed statically. If a
    precondition fails, `--mode chroot` warns and `--mode auto` silently falls back to
    static analysis; both record the reason as a coverage limitation. Probe output is
    parsed as untrusted text with bounded parsers.
11. **AI data flow.** The AI features are opt-in (`ai` extra; `scan --ai` and
    `--ai-live` are refused with `--offline`). They send data to the one LLM provider you configured and nowhere else
    (plus DuckDuckGo for the optional web-search tool, which only receives the model's
    query).
    - *Live analyst* (`--ai-live`): per pipeline stage, the stage title, the stage
      digest (a summary sentence and its key numbers, which can include service ids,
      executable paths, package names and vulnerability ids) and at most the 12 most
      recent raw-operation lines (for example file paths, package-database names, the
      host and path of vulnerability lookups and sandboxed command lines), cleaned,
      size-capped and fenced as untrusted data, plus the analyst's earlier conversation
      in the same scan. It has no tools, its output is display-only and never written
      into the report, and `--ai-budget` (default USD 0.10) caps its spend.
    - *Assessment* (`--ai`, `ai analyze`): whatever the model asks for through the
      read-only report tools (summary, threats, chains, packages, services, supply-chain
      findings, prefetched intel, fix plan), paged and size-capped. `--max-cost` caps it.
    - Neither ever sends file contents, container environment values or the report file
      itself. `--ai-redact paths|packages|all` masks file paths and/or package names,
      purls and CPEs with per-run keyed tokens before anything is sent, and unmasks the
      answer locally; with `packages` the live analyst gets stage titles and numbers only.

    Where the data goes, per provider:

    | Provider | Destination | Credentials (never logged or written to reports) |
    |---|---|---|
    | `anthropic`, `openai`, `google`, `groq`, `mistral`, `openrouter` | the vendor's public API | the vendor's API key variable |
    | `ollama` | the endpoint in `OLLAMA_BASE_URL` (normally this machine) | none |
    | `bedrock` | `bedrock-runtime.<region>.amazonaws.com` in your AWS account; the cross-region inference profile in the model id (`us.`, `eu.`, `apac.`) decides which regions may serve it | boto3 credential chain (keys, profile/SSO, web identity, task/instance role) or `AWS_BEARER_TOKEN_BEDROCK`; SigV4-signed |
    | `azure` | your Azure OpenAI resource at `AZURE_OPENAI_ENDPOINT` | `AZURE_OPENAI_API_KEY` or a Microsoft Entra ID token from `DefaultAzureCredential` |
    | `google-cloud` | `<location>-aiplatform.googleapis.com` for your project (`GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`) | Application Default Credentials only; API keys are never used on this route |

    The three cloud routes are never auto-detected, never used as a fallback for another
    provider, and never fall back to another provider, so a scan configured for your
    cloud account cannot spill to a public API. Provider-side retention and training
    terms are the provider's and your contract's; this tool does not change them.
12. **Live process reads in `host:` mode only.** When the target is `host:`, and for no
    other target, the tool reads the running host's `/proc`: for each process its
    `maps` (which files it has mapped as executable code), `cgroup` (its systemd unit),
    `comm` (its name) and the `ns/mnt` and `/proc/self` links. It never writes there,
    sends no signal and attaches to nothing (no ptrace). It sees only what your
    privileges allow: other users' processes are skipped without root, and the count
    is recorded as a coverage limitation. Processes in other mount namespaces
    (containers) are counted but not compared. Process names and paths from `/proc`
    are untrusted text: they are sanitised, and they can only add `loaded_in_memory`
    evidence and `stale_library` findings, never mark a vulnerability `not_affected`.
13. **Enrich input.** The SBOM given to `enrich --sbom` (or `scan --sbom`) is a host
    file you name and is treated as untrusted: only a regular file of at most 256 MiB is
    read, it is parsed as JSON only (no XML), nothing it references (URLs, BOM-Links,
    external references) is fetched, and malformed purls, serial numbers and hashes are
    dropped before parsing. It adds no network host, subprocess or write location.

### What it does not protect against

- **Chroot mode runs code from the target.** The sandbox narrows what that code can do;
  it cannot make running it as safe as not running it. The sandboxed program still makes
  system calls to the host kernel, so a kernel vulnerability (user-namespace code paths
  in particular) could allow an escape, and no seccomp filter is applied yet. When the
  scanner runs as root it starts bubblewrap as host `nobody`, so an escape would not land
  as root. A compromised target also controls the tools that answer the probes, so the
  probes only confirm or add evidence and never remove a service, package or library
  from the report. Keep the default static mode for targets you consider hostile, or
  scan them in a disposable VM.
- **The `--journal` file** is created owner-only (0600) with sanitised messages, but it
  describes the scanned system in report-level detail: store it privately.
- **The cache directory is trusted.** Whoever can write to it can plant vulnerability
  data, or (with `--result-cache`) a stored inventory that a later scan of the same image
  re-uses instead of reading the image. Stored reports are validated against the schema
  and size-capped before use, but keep the cache directory private to the scanning user.

- **`host:` mode** reads the running system you invoke it on, with your privileges,
  including the memory maps of every process you may see (item 12). That is by design;
  run it as an unprivileged user when possible, and keep its reports private.
- **Container engines.** `docker:NAME` / `podman:NAME` / `nerdctl:NAME` talk to the engine
  you have access to. Access to the Docker socket is root-equivalent on the host. Prefer
  scanning `docker save` / `docker export` archives (`docker-archive:` / `tar:`) in CI.
- **What a registry tag points to.** `registry:` verifies every download against its
  digest, but a tag is whatever the registry says it is today. Pin `@sha256:...` when the
  exact image matters. Credential helpers are programs from your own `PATH` and Docker
  config, run with your privileges.
- **Resource exhaustion** beyond the built-in caps on extremely large inputs. Run scans of
  untrusted images with normal CI time and memory limits.
- **Accuracy.** Missed or incorrect vulnerability matches are bugs, and you can report
  them as normal issues. A silent "all clear" caused by a failed data source is a
  security bug, so report that privately.

### Running the container image safely

```sh
docker run --rm --network none --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  -v /path/to/rootfs:/target:ro -v "$PWD/out:/out" --user "$(id -u):$(id -g)" \
  ghcr.io/morpheuslord/startup-sbom scan dir:/target --offline -o /out
```

The image runs as an unprivileged user (uid 65532) and does not need the Docker socket.
Add `--user 0` only when the mounted rootfs contains root-only files; keep the target
mount `:ro`. Drop `--network none` and `--offline` to allow vulnerability lookups.

## Supply chain of Startup-SBOM itself

- Dependencies are locked in `uv.lock`. CI audits them (`uv audit`), and Dependabot proposes
  grouped weekly updates with a 7-day cooldown.
- All GitHub Actions are pinned to full commit SHAs. Workflows run with least-privilege
  tokens, are linted by zizmor, and are analysed by CodeQL.
- PyPI releases are published with **Trusted Publishing** (no long-lived tokens) and carry
  **PEP 740** attestations, plus GitHub build-provenance attestations:
  `gh attestation verify <file> -R morpheuslord/Startup-SBOM`.
- Container images are multi-arch, non-root, and ship BuildKit SBOM and provenance plus a
  Sigstore-signed attestation:
  `gh attestation verify oci://ghcr.io/morpheuslord/startup-sbom:<version> -R morpheuslord/Startup-SBOM`.
- Every GitHub release includes a CycloneDX SBOM of the tool's own runtime dependencies
  (`startup-sbom-<version>.deps.cdx.json`) and the build provenance as release assets:
  the full Sigstore bundle (`startup-sbom-<version>.provenance.sigstore.json`) and its
  DSSE envelope with the SLSA provenance statement (`startup-sbom-<version>.intoto.jsonl`).
  Verify a download offline with
  `gh attestation verify <file> -R morpheuslord/Startup-SBOM --bundle startup-sbom-<version>.provenance.sigstore.json`.
- OpenSSF Scorecard runs weekly and on every push to `main`; results are public at
  <https://scorecard.dev/viewer/?uri=github.com/morpheuslord/Startup-SBOM>.
