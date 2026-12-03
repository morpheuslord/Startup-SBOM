# Kubernetes

The Helm chart in `deploy/helm/startup-sbom/` runs Startup-SBOM on a schedule inside a cluster:

* a **CronJob** that scans workload images **by digest** through the `registry:` target, and
* an optional **DaemonSet** that scans each node's root filesystem **read-only**.

Reports go to a PVC, to S3 through an uploader container you control, or to Dependency-Track. Startup-SBOM itself gets no new credentials and no Kubernetes API access. A later operator that writes a report resource per workload is described in [the operator design note](design/k8s-operator.md).

Requirements: Kubernetes 1.30 or later, Linux nodes. The `registry:` target needs a Startup-SBOM release that includes it.

## Install

```sh
helm install sbom deploy/helm/startup-sbom -n startup-sbom --create-namespace -f my-values.yaml
```

A minimal `my-values.yaml`:

```yaml
image:
  digest: sha256:...            # pin the scanner image
cronjob:
  schedule: "0 3 * * *"
  images:
    - ref: docker.io/library/nginx
      digest: sha256:...
    - ref: registry.example.com/team/api
      digest: sha256:...
      name: team-api
  dockerConfigSecret: registry-pull   # optional, for private registries
```

Run a scan right away with `kubectl -n startup-sbom create job --from=cronjob/sbom-startup-sbom-images first-run`.

## Image scans (CronJob)

Each entry in `cronjob.images` becomes `startup-sbom scan registry:<ref>@<digest>`. Digests are required: the chart refuses to render a tag-only entry, so every run scans exactly the bytes you named. Get a digest with `docker buildx imagetools inspect <image>` or `crane digest <image>`.

* **Private registries:** create a `kubernetes.io/dockerconfigjson` Secret and set `cronjob.dockerConfigSecret`. It is mounted read-only as `~/.docker/config.json`, which the `registry:` target reads. Cloud credential helpers are not in the image; refresh a pull secret with your usual tooling instead.
* **Multi-arch images:** set `cronjob.platform` (for example `linux/arm64`).
* **Network:** the CronJob needs to reach the registry and, unless `cronjob.offline` is set, the vulnerability feeds in the allow-list (listed in `SECURITY.md`).
* A failed image scan is logged and skipped. Its partial output is deleted and never published, and the Job ends as failed so your alerting sees it.

## Node scans (DaemonSet)

Enable with `daemonset.enabled: true`. Each pod mounts the node's `/` read-only at `/host` and runs `startup-sbom scan dir:/host --offline` every `daemonset.interval` seconds. The report describes the node as installed: packages, boot services, setuid binaries, attack chains and, on cloud nodes, [identity hints](outputs.md#native-report-schema-23) such as the cloud-init instance id.

### DaemonSet permissions

Everything below is set by the chart. This is what each setting is for, and what it costs.

| Setting | Value | Why |
|---|---|---|
| `hostPath` volume | `/` (type `Directory`), mounted `readOnly` at `/host` | The scan reads the node's files. Nothing else from the host is shared. |
| `recursiveReadOnly` | `IfPossible` (default), `Enabled`, or off | A hostPath mount includes every filesystem mounted below `/` (`/run`, `/boot/efi`, other pods' volumes under `/var/lib/kubelet`). `readOnly` alone only covers the top mount. `recursiveReadOnly` makes the kernel enforce read-only on all of them. It needs Kubernetes 1.30+, a runtime that supports it (containerd 2.0+, CRI-O 1.30+) and Linux 5.12+. `IfPossible` falls back silently on older nodes; set `Enabled` to refuse to start there instead. |
| User | uid 65532, `runAsNonRoot: true` (default) | Package databases, unit files, os-release and binaries are world-readable, which covers the inventory, services and most chains. Root-only files are skipped and the scan records them as limitations. |
| `daemonset.runAsRoot: true` | uid 0, still no capabilities | Opt-in for full coverage: uid 0 owns most root-only files (`/etc/sudoers.d`, `/root`, some drop-ins), so it can read them through the owner bits without any capability. It still cannot read files owned by other users with mode 0600. **What it exposes:** uid 0 also owns the node's root-only Unix sockets (containerd, kubelet), and a Unix socket can be connected to even on a read-only mount. A compromised scanner running as uid 0 could therefore talk to the container runtime, which means taking over the node. It can also read other pods' Secret volumes under `/var/lib/kubelet/pods`. Keep it off unless you need those files; SELinux-enforcing nodes block the socket path for container processes. |
| Capabilities | `drop: [ALL]`, `privileged: false`, `allowPrivilegeEscalation: false` | A static, read-only scan needs none. |
| `readOnlyRootFilesystem` | `true` | The scanner writes only to `/tmp`, `/out`, `/cache` and its home folder, which are emptyDir or PVC volumes. |
| seccomp | `RuntimeDefault` | No unusual syscalls are needed. |
| Host namespaces | `hostPID`, `hostNetwork`, `hostIPC` all `false` | Files are all the scan reads. (`host:` mode, which reads the live `/proc`, is not used.) |
| Service account token | not mounted | The scanner never calls the Kubernetes API. |
| Pod Security Admission | namespace level `privileged` | `baseline` and `restricted` reject any hostPath volume. Give the DaemonSet its own namespace so that the exemption covers nothing else. Every other field already meets `restricted`. |

### Running containers (optional)

`daemonset.runningContainers.enabled` also scans each running container's root filesystem under the containerd task directory (`/run/containerd/io.containerd.runtime.v2.task/k8s.io/<id>/rootfs`). Containers started after the pod need `mountPropagation: HostToContainer` to show up, and Kubernetes does not allow that together with `recursiveReadOnly`. So this mode makes the mounts below `/host` read-only only where the files' own permissions say so. Combined with `runAsRoot`, the scanner could write into other containers' root filesystems if it were compromised. The chart refuses to render it with `recursiveReadOnly` set, and you have to turn that off explicitly.

For workloads, scanning their images by digest with the CronJob is usually the better choice: it reports the same files, keeps the image digest in the report, and needs no host access.

### Vulnerability data offline

Node scans run `--offline`, so they need vulnerability data in the cache (`STARTUP_SBOM_CACHE_DIR=/cache`). Without it the report still lists packages, services and chains, and says under `metadata.coverage.limitations` that vulnerability data was missing.

* `intel.existingClaim`: a PVC with a filled cache (for example from `startup-sbom db update` run by your own Job), mounted read-only.
* `intel.bundle`: import a signed intel bundle from a PVC into each pod's cache with `startup-sbom db import` (needs a release with the air-gap bundle commands).

## Outputs

Reports are always written to `/out` first, laid out as:

```
images/<name>/<YYYYMMDDTHHMMSSZ>/report.json, sbom.cdx.json, ...
nodes/<node>/node/<run>/...
nodes/<node>/containers/<container-id>/<run>/...
```

Each folder also holds `LATEST` (the newest finished run), `project-name` and `project-version`. Runs are written to `<run>.partial` and renamed when complete. `keepRuns` (default 5) old runs are kept per subject.

| Output | Values | Notes |
|---|---|---|
| PVC | `output.pvc` | Created by the chart (kept on uninstall) or `existingClaim`. Use `ReadWriteMany` when the DaemonSet writes from several nodes. |
| S3 | `output.s3` | An `upload-s3` container runs the AWS CLI image (pinned by digest) with `aws s3 sync`. Credentials come from the pod's identity (`serviceAccount.annotations` for IRSA, EKS Pod Identity, or `extraEnv`/`envFrom` with your own Secret), never from Startup-SBOM. Replace the command with `output.s3.command` for other tools, for example MinIO's `mc mirror`. |
| Dependency-Track | `output.dependencyTrack` | An `upload-dependency-track` container (curl image pinned by digest) posts each new `sbom.cdx.json` to `/api/v1/bom` with `autoCreate=true`. Project name is the image reference (or `node/<node>`), project version the digest (or `rootfs`). The API key comes from your Secret and is passed to curl on stdin. Needs `cyclonedx` in `formats`. Use `caConfigMap` for a private CA. |

In the CronJob the scan runs as an init container and the uploaders run after it. In the DaemonSet the uploaders run beside the scanner and pick up new runs every `interval` seconds.

## Verification

The chart is checked with `helm lint --strict`, rendered with `helm template` for several value sets (`deploy/helm/startup-sbom/ci/`), and the output validated with kubeconform in strict mode against the Kubernetes 1.33 schemas, all from pinned containers:

```sh
H="docker run --rm --network none -v $PWD/deploy/helm/startup-sbom:/chart:ro \
  alpine/helm:3.19.0@sha256:aef9b56f64e866207d9591d0abd8f6d767b36aadd12edf68f8a719716d9d29c9"
$H lint --strict /chart --kube-version 1.33.0 -f /chart/ci/full-values.yaml
$H template sbom /chart --kube-version 1.33.0 -f /chart/ci/full-values.yaml > rendered.yaml
docker run --rm -v $PWD:/m:ro \
  ghcr.io/yannh/kubeconform:v0.7.0@sha256:85dbef6b4b312b99133decc9c6fc9495e9fc5f92293d4ff3b7e1b30f5611823c \
  -strict -summary -kubernetes-version 1.33.0 /m/rendered.yaml
```

The shell drivers in `files/` are covered by `tests/deploy/test_helm_scripts.py`.
