# Design: cloudg exchange format (D4)

Status: Startup-SBOM side implemented in report schema 2.3. The cloudg importer is not built yet and lives in the cloudg repository.

## Goal

One path from a boot-service CVE to cloud data:

```
Internet → security group allows 22 → sshd KEV vulnerability → root on the instance
         → instance-role credentials via IMDS → s3:GetObject on bucket X
```

Startup-SBOM knows everything up to "root on the instance" and, from the disk, whether cloud credentials sit on that machine. cloudg knows the network edges in front of the instance and the IAM edges behind it. The exchange format is the contract between the two halves.

## Decisions

| Question | Choice | Why |
|---|---|---|
| New file format or the native report? | The native JSON report (`-f json`, schema 2.3 or later), plus an optional envelope written by the orchestrator | The report already carries stable ids, chains and evidence; a second format would drift. cloudg reads a documented subset and ignores the rest. |
| Where does identity come from? | Two sources. The report's `identity` holds hints read from the disk. The envelope holds what the orchestrator knows for certain (it took the snapshot). The envelope wins on conflict. | A disk can lie or be stale. An AMI baked from a running instance still carries the builder's cloud-init instance id until cloud-init runs again. |
| How is the cloud hop modelled? | A new chain goal `cloud_credentials` reached by rule R13 from `root`. Existing chains are not changed. | Chain ids are content hashes of the path. Appending a step to existing chains would change their ids on every cloud host. Adding new chains keeps every existing id stable. |
| What does cloudg join on after the hop? | `attack_chains[].terminal_privilege`, a fixed enum | Goals such as `persistence` or `cloud_credentials` are outcomes, not privileges. cloudg needs to know whether the attacker was root, out of a container, or on the host. |
| Containers | No R13 step for container scans | An image says nothing about the node it will run on. cloudg joins containers by `identity.image_digest` to the workloads that run that digest and decides about node credentials itself. |
| Unprivileged IMDS access | Not modelled | Any local user can usually reach IMDS. The brief asks for the conservative "after root" step; cloudg may add a `local:* → instance role` edge if its data shows IMDSv1 or no hop limit. |

## What the report provides

### `identity` (top level, may be `null`)

| Field | Source on disk | Notes |
|---|---|---|
| `cloud_provider` | cloud-init datasource (`/var/lib/cloud/instance/datasource`, `/var/lib/cloud/data/result.json`), `v1.cloud_name` in `/run/cloud-init/instance-data.json`, else the cloud agent found, else an EC2-shaped instance id | `aws`, `gcp`, `azure`, `oracle`, `alibaba`, `ibm`, `openstack`, ...; `nocloud`, `none`, `lxd`, `maas`, `ovf`, `vmware`, `configdrive`, `wsl` mean "not a cloud with instance credentials" |
| `instance_id` | `/var/lib/cloud/data/instance-id`, else the name the `/var/lib/cloud/instance` symlink points to, else `v1.instance_id` | |
| `account_id` | `ds.dynamic.instance-identity.document.accountId` in instance data | Live nodes on EC2 only |
| `region`, `availability_zone` | `v1.region`, `v1.availability_zone` in instance data | Live nodes only (`/run` is not on a disk snapshot) |
| `cloud_image_id` | `ds.meta_data.ami-id` in instance data | Live nodes only |
| `image_id`, `image_version` | `/etc/image-id` (`image_name`, `image_version`), else `IMAGE_ID`/`IMAGE_VERSION` in os-release, else `/etc/cloud/build.info` (`build_name`, `serial`) | Build-recorded names, not provider ids |
| `image_digest`, `image_reference` | How the target was acquired: the container's image digest, else the target digest | Container and image targets |
| `cloud_agents` | Presence of `amazon-ssm-agent`, `google-guest-agent`, `google-osconfig-agent`, `waagent`, `azcmagent`, `oracle-cloud-agent`, `aliyun-service` | |
| `credential_files` | Presence of `.aws/credentials`, gcloud and Azure CLI token caches, `.oci/config` under `/root` and `/home/*`, and `/etc/boto.cfg` | Contents are never opened |
| `evidence` | In-image paths each hint was read from | |

Every value must look like an identifier (`[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255}`); anything else from the disk is dropped. Treat all of them as claims, not facts.

### Chains

For each `attack_chains[]` entry cloudg needs:

| Field | Use |
|---|---|
| `id` | Stable chain id (`chain-<sha256(entry + path)[:12]>`). Same input, same id. |
| `entry` | `remote` joins to cloudg's internet exposure; `local:*` chains need a foothold cloudg cannot see. |
| `goal` | `cloud_credentials` chains are the ones to continue through IAM. |
| `terminal_privilege` | `user`, `root`, `container_escape`, `host` |
| `score`, `likelihood`, `ssvc_decision`, `mitigated` | Ranking and filtering |
| `steps[].id`, `rule`, `from_state`, `to_state`, `technique.id`, `threat`, `vulnerability`, `service`, `evidence` | Rendering and linking each hop |

To check the network half, follow the first step's `threat` to `threats[]` and read `listens[]` (`protocol`, `port`, `scope`). cloudg matches those ports against the security groups or firewall rules in front of the instance. A step with `rule: "R13"` and `to_state: "cloud_credentials"` is the hand-over point: its `technique.id` is `T1552.005` when the credentials come from the metadata service and `T1552.001` when only credential files were found.

## Orchestrator envelope (optional, recommended)

An orchestrator that scans a disk snapshot (see [cloud disk scanning](cloud-disk-scanning.md)) knows where the disk came from. It writes `envelope.json` next to the report:

```json
{
  "exchange_version": "1",
  "report": "report.json",
  "report_sha256": "9f2c…",
  "source": {
    "provider": "aws",
    "account_id": "123456789012",
    "region": "eu-west-1",
    "instance_id": "i-0123456789abcdef0",
    "volume_id": "vol-0abc…",
    "snapshot_id": "snap-0def…",
    "image_id": "ami-0fedcba9876543210",
    "taken_at": "2026-12-03T10:00:00Z"
  },
  "orchestrator": {"name": "cloudg", "version": "x.y.z"}
}
```

Rules for the envelope:

* Every `source` field is optional. A field that is present overrides the matching `identity` field.
* `report_sha256` is the SHA-256 of the report file as written, so a moved or edited report is detected.
* The envelope is not part of Startup-SBOM's report schema, and Startup-SBOM never writes or reads it.

## Join rules for the importer

1. Instance: `(provider, account_id, region, instance_id)` from the envelope. If there is no envelope, use the report's `identity`, and accept the match only when cloudg's inventory has that instance id in a known account. Mark matches made from disk hints only as lower confidence.
2. If `identity.instance_id` disagrees with the envelope's `instance_id`, the disk was most likely baked from another instance. Keep the envelope's id and record the mismatch.
3. Images: `identity.cloud_image_id` maps to the image node. `identity.image_digest` maps to registry images and to the workloads running that digest.
4. Chains: for each chain on a matched instance with `goal == "cloud_credentials"`, add an edge from the instance node's "root" state to its instance role (or to the credentials named by the R13 evidence), then continue with cloudg's own IAM analysis. Chains with `terminal_privilege` of `root` or higher but no R13 step mean no cloud credentials were seen on the disk. cloudg may still continue them if it knows the instance has a role.

## Compatibility

* Schema changes are additive. cloudg must ignore unknown fields and accept `identity: null` and `terminal_privilege: null` (reports older than 2.3).
* The `TerminalPrivilege` values and the goal name `cloud_credentials` are part of the contract. New values may be added in a minor schema version; existing ones will not be renamed.
* `startup-sbom schema` prints the exact JSON Schema for the report.

## Privacy

Instance and account ids are identifiers, not secrets. Credential files are reported by path only. Reports from cloud hosts are still inventory data and should be stored with the same care as the cloud inventory itself.
