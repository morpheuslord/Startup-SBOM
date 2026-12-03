# Design: agentless cloud disk scanning (D1d)

Status: contract only. Startup-SBOM does not snapshot, attach or mount anything, and will not. The orchestration lives in a separate tool (the natural home is cloudg, see [cloudg exchange](cloudg-exchange.md)). This page is the contract that orchestrator must follow so that a scan of a copied VM disk is safe and gives the same answer as a scan of the running machine.

## Why the scanner stays out of it

`SECURITY.md` promises that Startup-SBOM never mounts, never executes target content and only reads inside the root it is given. Snapshotting and attaching disks needs cloud credentials and root on a scanner VM. Keeping that in the orchestrator means the scanner keeps no cloud credentials and adds no new network hosts or subprocesses.

## Flow

```
orchestrator                                    disposable scanner VM
------------                                    ---------------------
1. snapshot the target volume(s)
2. create volume(s) from the snapshot
   in the scanner VM's zone
3. attach read-only where the cloud allows it  → 4. mount read-only (flags below)
                                                  5. startup-sbom scan dir:/mnt/x --offline ...
                                                  6. hand /out back (report + envelope)
7. detach, delete volume and snapshot          ← 8. unmount; the VM is thrown away
```

The scanner VM is single-use, has no instance role (or one that can do nothing), and has no outbound network access during the scan.

## Mounting: the read-only contract

The disk is untrusted. The goal is that nothing on it runs, nothing on it is written, and no device node on it is honoured.

1. Mark the block device read-only before mounting: `blockdev --setro /dev/nvme1n1` (and each partition).
2. Mount with `ro,noexec,nodev,nosuid` plus the filesystem flag that stops journal replay. A plain `ro` mount of a filesystem that was not cleanly unmounted (every live snapshot) still replays the journal and writes to the device.

| Filesystem | Mount options |
|---|---|
| ext4 / ext3 | `ro,noexec,nodev,nosuid,noload` |
| xfs | `ro,noexec,nodev,nosuid,norecovery,nouuid` (`nouuid` because a copy of the scanner's own image has the same UUID) |
| btrfs | `ro,noexec,nodev,nosuid,rescue=nologreplay` |

3. LVM: activate read-only (`vgchange -ay --readonly`). If the volume group name clashes with the scanner VM's own, use a scanner image without LVM rather than renaming the copy.
4. Separate partitions: mount the root partition at `/mnt/x`, then any separate `/usr`, `/var` or `/boot` partitions at `/mnt/x/usr` and so on, with the same flags. Use the target's `/etc/fstab` only as a hint for which partition goes where. Never run its mount units.
5. Guest-level encryption (LUKS) is out of scope: the scanner has no keys. Provider-managed volume encryption is transparent and needs no special handling.
6. Kernel filesystem drivers parsing a hostile image are themselves an attack surface. The disposable VM is the main mitigation. An orchestrator that wants more isolation can mount through libguestfs (`guestmount --ro`), which runs the filesystem code inside a small appliance VM.

## Running the scan

```sh
startup-sbom scan dir:/mnt/x --offline --mode static --no-live \
  -f json -f cyclonedx -o /out
```

* `dir:` with the mount point. Paths in the report are paths inside the disk (`/usr/sbin/sshd`), not `/mnt/x/usr/sbin/sshd`.
* `--offline`: the scanner VM has no network access. Vulnerability data comes from the cache directory (`STARTUP_SBOM_CACHE_DIR`, default `~/.cache/startup-sbom`), filled beforehand with `startup-sbom db update` on a connected machine and copied in, or from an intel bundle once `db export/import` lands (B7). Without cached data the scan still gives the inventory, services and chains, and records the missing data under `metadata.coverage.limitations`.
* `--mode static` (the default). Do not use `chroot` mode on a foreign disk: it runs the target's own tools, even though they run inside a sandbox.
* Run as root on the scanner VM so root-only files on the disk (for example `/etc/sudoers.d`, `/root`) are readable. The `ro,noexec,nodev,nosuid` mount and the scanner's read-only design are what keep this safe.
* Do not pass `--fail-on`. Exit code `1` is a policy result and is not useful here. Treat `2` (target error) and `3` (internal error) as a failed scan and keep the log.

## Output

* `report.json`: the native report. Schema 2.3 or later includes the `identity` block (cloud-init instance id, datasource provider, image ids, cloud agents, credential files by presence) and `terminal_privilege` on every chain. Region, zone, account and AMI id come from `/run/cloud-init/instance-data.json`, which lives on `/run` and is therefore missing on a disk copy. The orchestrator supplies those in the envelope.
* `envelope.json`: written by the orchestrator, not by Startup-SBOM. It records what the orchestrator knows for certain (provider, account, region, instance id, volume and snapshot ids, time) and the SHA-256 of `report.json`. Its format is in [cloudg exchange](cloudg-exchange.md#orchestrator-envelope-optional-recommended). The envelope wins over the report's own hints.
* Any other formats (`-f cyclonedx`, `-f sarif`, ...) work unchanged.

## Identity caveats

* A disk image baked from a running instance carries that instance's cloud-init state until cloud-init runs again on the new machine. The report's `identity.instance_id` can therefore name the builder, not the scanned instance. This is why the envelope's instance id is authoritative.
* `identity.cloud_agents` and `identity.credential_files` are checked for presence only. Their contents are never read.
* The R13 "cloud credentials reachable" chain step is added when cloud-init recorded a cloud instance, a cloud agent is installed, or credential files are present, and a chain reaches root.

## What Startup-SBOM guarantees in this mode

* No writes inside `/mnt/x`, no execution of anything under it, reads confined to it (symlinks are resolved inside the root).
* No network access with `--offline`.
* The same report for the same disk contents and the same cached data, apart from `scan_id` and timestamps. Chain, step, threat and package ids are content hashes.
