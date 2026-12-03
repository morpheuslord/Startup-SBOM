# startup-sbom Helm chart

Scheduled Startup-SBOM scans in Kubernetes:

* a CronJob that scans workload images by digest (`registry:<ref>@<digest>`), and
* an optional DaemonSet that scans each node's root filesystem read-only (`dir:/host --offline`).

Reports go to a PVC, to S3 through an uploader container that uses your pod identity, or to Dependency-Track.

```sh
helm install sbom deploy/helm/startup-sbom -n startup-sbom --create-namespace -f my-values.yaml
```

Read `Docs/kubernetes.md` before enabling the DaemonSet. It explains every permission the DaemonSet needs, and what `daemonset.runAsRoot` and `daemonset.runningContainers` expose. All settings are documented in `values.yaml`.
