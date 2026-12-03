# Design: Kubernetes operator (D1c phase 2)

Status: design only. Phase 1 is the Helm chart ([Kubernetes](../kubernetes.md)). Nothing here is built yet.

## Goal

Platform teams already know the trivy-operator pattern: every workload gets a report object next to it, and dashboards and admission policies read those objects. The operator gives Startup-SBOM the same shape. It watches workloads, scans each distinct image digest once, and writes a `StartupSBOMReport` per workload.

## What changes compared with the chart

| | Chart (phase 1) | Operator (phase 2) |
|---|---|---|
| What gets scanned | Images listed in values | Every image digest running in the selected namespaces |
| When | On a schedule | When a new digest appears, and again when the vulnerability data is refreshed (rematch, B9) |
| Where results go | PVC, S3, Dependency-Track | A `StartupSBOMReport` object per workload, plus the same optional outputs |
| Kubernetes API | None | Read workloads, write reports |

## Custom resource

`StartupSBOMReport` (`startup-sbom.io/v1alpha1`, namespaced), owned by the workload's controller (Deployment, StatefulSet, DaemonSet, CronJob, or a bare Pod) so it is deleted with it. One report per container image of the workload.

```yaml
apiVersion: startup-sbom.io/v1alpha1
kind: StartupSBOMReport
metadata:
  name: deployment-web-nginx            # <kind>-<name>-<container>
  namespace: shop
  labels:
    startup-sbom.io/image-digest: sha256-4f1c…   # label-safe form
  ownerReferences: [...]
report:                                  # status-like data; no spec
  image: docker.io/library/nginx@sha256:4f1c…
  scanner: {version: 2.1.0, schemaVersion: "2.3"}
  scannedAt: "2026-12-03T10:00:00Z"
  summary: {critical: 1, high: 4, kev: 1, act: 1, attend: 2, attackChains: 3}
  topChains:                             # at most 5, by score
    - {id: chain-1a2b3c4d5e6f, entry: remote, goal: root, terminalPrivilege: root, score: 71.2}
  topThreats:                            # at most 20, by risk
    - {id: threat-…, vulnerability: CVE-2024-6387, package: "pkg:deb/debian/openssh-server@…", ssvc: Act}
  fullReport:                            # where the native JSON lives
    configMap: sbom-4f1c…               # or s3://… / pvc path
```

Why a summary and not the full report: objects in etcd are limited to about 1.5 MiB and every object is watched by many clients. The native report for a large image is often bigger than that. The full report lives in a ConfigMap only when it fits (compressed, under 900 KiB), otherwise in the configured PVC or S3 location, and the CR points at it.

A cluster-scoped `StartupSBOMNodeReport` covers the DaemonSet's node scans in the same way.

## Controller

* **Language:** Python with kopf. The scanner is Python, so the operator can import the report models directly (`startup_sbom.models.Report`) to build the summary, with no second schema to keep in sync. A Go rewrite stays possible because the CRD is the contract.
* **Watches:** Pods (to learn the running image digests from `status.containerStatuses[].imageID`) and the workload kinds above (to find owners).
* **Dedup:** a scan is keyed by image digest, not by workload. Ten Deployments running one digest cost one scan. The result cache from D1b (key: manifest digest, tool version, options hash) is what makes this cheap.
* **Scan jobs:** the operator never scans in its own process. It creates a Job running the same container and security settings as the chart's CronJob, with the `registry:` target, and reads the report from the Job's output volume. Concurrency is capped (`maxConcurrentScans`, default 3).
* **Rescans:** when the intel cache is refreshed, reports are re-matched (B9) without pulling images again; a full rescan happens only when the scanner version changes.
* **Private registries:** the scan Job gets the workload's `imagePullSecrets`, copied as a short-lived Secret in the operator namespace and deleted with the Job.

## RBAC

| Resource | Verbs | Why |
|---|---|---|
| pods, replicasets, deployments, statefulsets, daemonsets, jobs, cronjobs | get, list, watch | Find running digests and their owners |
| startupsbomreports, startupsbomnodereports | get, list, watch, create, update, patch, delete | Write results |
| jobs (operator namespace only) | create, delete | Run scans |
| secrets (operator namespace only) | create, delete | Pass pull secrets to scan Jobs |
| configmaps (report namespaces) | create, update, delete | Full reports that fit |
| secrets (other namespaces) | get | Read workloads' `imagePullSecrets` (opt-in, off by default) |

The operator pod itself follows the chart's pod security settings (non-root, read-only root filesystem, no capabilities, RuntimeDefault seccomp) and needs no host access. Node scans stay with the DaemonSet.

## Open questions for later

* Whether to emit the summary as Kubernetes Events too (useful for alerting, noisy at scale).
* Whether admission control (block a Pod whose image has an Act-level chain) belongs here or in an existing policy engine reading the CRs. The current answer is the policy engine: Kyverno or Gatekeeper can read `StartupSBOMReport` without new code here.
* API group name, once the project has a domain.
