# Runtime Evidence

Static analysis says which code a service *can* load. When you scan the machine you are on (`host:`), Startup-SBOM also looks at what the running processes *have* loaded, and uses that for two things:

* **`loaded_in_memory` evidence.** A package whose code is mapped into a running process gets that fact recorded on it. It raises the confidence of the threats and attack-chain steps that depend on that code.
* **Stale-library findings.** If a process still has the old copy of a library or program mapped after a package upgrade replaced it on disk, the fix is installed but not in effect. The finding names the service you have to restart.

This only happens for `host:` targets. Images, archives and `dir:` targets are never compared with the processes of the machine running the scan. The code is in `src/startup_sbom/sources/host.py` (`ProcReader`) and `src/startup_sbom/runtime.py` (`RuntimeEvidence`).

```bash
sudo startup-sbom scan host: -f json -f html -o out/
```

## What is read

For every process listed in `/proc`, Startup-SBOM reads:

| File | Used for |
|---|---|
| `/proc/<pid>/maps` | the executable, file-backed mappings: path, inode, and the `(deleted)` marker |
| `/proc/<pid>/cgroup` | the systemd unit the process belongs to (cgroup v2, or the v1 `name=systemd` hierarchy) |
| `/proc/<pid>/comm` | the process name, used only when the process has no unit |
| `/proc/<pid>/ns/mnt`, `/proc/self` | to skip the scanner itself and processes in other mount namespaces |

Nothing is written, no signal is sent and no process is attached to. Only mappings with execute permission count, so data files, fonts and locale archives are ignored. A mapping counts when a package database owns its path (through the same symlink-aware ownership index the rest of the scan uses) or when it is a binary or library already in the report. Anything else, such as `memfd:` regions or JIT caches, is ignored.

## How the results show up

**Packages.** `packages[].loaded_by` lists who has the package's code mapped: a service id (`systemd:ssh.service`) when the unit is in the report, otherwise the unit name (`user@1000.service`, `session-3.scope`), or `process:<name>` for a process without a unit. `packages[].evidence` holds the id of one `loaded_in_memory` evidence entry in `evidence[]`, for example:

```json
{"id": "ev:3f1c…", "kind": "loaded_in_memory",
 "statement": "libssl3 3.0.15-1 is loaded in memory by ssh.service, cron.service",
 "source": "/proc/<pid>/maps", "locator": "/usr/lib/x86_64-linux-gnu/libssl.so.3"}
```

**Threats.** The evidence joins the reachability premises of every threat in that package. When one of the threat's own services has the package loaded (or the threat has no service at all), the execution-path fact is raised to high confidence and its statement ends in `(seen loaded in memory)`. A library reached only through a low-confidence `dlopen` edge is a typical case. Being loaded by some *other* process adds the evidence but does not raise the path's confidence.

**Attack chains.** Each step whose threat package or service is loaded gets an evidence line starting with `loaded in memory on the live host:`, and the evidence id joins the step's derivation premises.

**Stale libraries.** One `supply_chain.findings[]` entry of kind `stale_library` per unit (or per process without a unit):

* `subject`: the service id, unit or `process:<name>` to restart;
* `title`: `ssh.service still runs replaced code of libssl3 3.0.15-1`;
* `detail`: what to do, e.g. `Restart ssh.service (systemctl restart ssh.service)`; `init.scope` gets `systemctl daemon-reexec`, a login session asks you to log out and back in;
* `evidence`: one line per process and file, e.g. `pid 812 (sshd) maps /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted on disk)` or `(replaced on disk: inode 1234 running, 5678 installed)`;
* `severity`: `high` when the service listens on the network or the package has an open vulnerability, otherwise `medium`.

A mapping is stale when the kernel marks it `(deleted)`, or when the file now at that path has a different inode than the one mapped (package managers install a new file and rename it over the old one). Only inodes are compared: on btrfs the device number in `maps` and the one `stat` reports differ even for the same file.

The findings flow into every output that shows supply-chain findings: SARIF, Markdown, HTML, the console summary and the AI tools.

**Coverage.** `metadata.coverage.live_processes` is the number of processes whose maps were read. The stage digest reads like `143 live process(es) read; code of 212 package(s) in memory; 2 service(s) still run replaced code`.

## Limits

* **Without root you see your own processes.** The kernel refuses to show other users' memory maps. Each refusal is counted, and the scan records the limitation `runtime evidence: the memory maps of N process(es) could not be read (run as root to see every process)`. A `/proc` mounted with `hidepid=` hides processes completely, so they are not even counted.
* **Containers are skipped.** A process in another mount namespace sees different files at the same paths, so comparing them with the host's files would be wrong. They are counted in a limitation; scan their images instead.
* **Not loaded now is not "never loaded".** A library can be loaded later, on demand, by a timer or by a login. The absence of `loaded_in_memory` evidence never lowers a score and never turns a vulnerability into `not_affected`, in VEX or anywhere else.
* **A snapshot.** Processes that start or stop during the scan may be missed. At most 16,384 processes are read.
* **Unowned code is not judged.** A deleted file that no package or reported binary claims (a removed package, a build directory) produces no finding.
