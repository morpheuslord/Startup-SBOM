# Rematch and Result Cache

New CVEs are published every day, but the images you run change far less often. Reading
an image again just to check it against today's advisories wastes most of the scan.
Startup-SBOM splits the work so you don't have to:

* `startup-sbom rematch REPORT.json` re-checks a stored report against current
  vulnerability data without the image.
* `startup-sbom scan --result-cache` does the same on its own when it sees an archive or
  image it has already inventoried.

Both re-run vulnerability matching, EPSS/KEV enrichment, VEX (`--vex`, vendor feeds),
the end-of-life check, supply-chain blast radius, threat reversal with SSVC, intel
prefetch (if asked) and attack chains, including the cloud-credential step (R13). They
skip everything that reads the target: OS and identity hints, package databases,
services, executables and libraries, language packages, repository provenance and, for
`host:`, the live `/proc` evidence. Those come from the stored report, so a rematched
`host:` report describes the processes as they were when the scan ran.

## `startup-sbom rematch`

```bash
# once, when the image is built
startup-sbom scan docker-archive:app.tar -f json -o inventory/

# every day after that, with no access to the image
startup-sbom rematch inventory/report.json -f json -f sarif -o today/ --fail-on high
```

`rematch` takes the matching options of `scan` (`--offline`, `--sources`, `--no-epss`,
`--no-kev`, `--no-derivative-fallback`, `--vex`, `--vendor-vex/--no-vendor-vex`,
`--no-eol`, `--prefetch-intel`, `--no-cvss-impact-gate`,
`--vex-unreachable-not-affected`), the output options (`-f`, `-o`, `--cdx-spec`,
`--sbom` to enrich another tool's SBOM, which defaults to `-f cyclonedx` as in `scan`)
the gates (`--fail-on`, `--policy`, `--exceptions`, `--profile`, `--profile-strict`) and
`-q`, `-v`, `--debug`. A rematch is gated afresh: the policy verdict of the stored report
is not carried over, so expiring exceptions and new advisories both count. Its
`report.json` works with [`startup-sbom diff`](diff.md) like any other report, which is a
quick way to see what changed overnight. VEX is applied at rematch time: pass the same
`--vex` files to get the same verdicts, or new ones to apply them without re-scanning. Exit codes are the
same as for `scan`; a file that is not a report of this schema version, or a report
without an inventory, is a usage error (exit code `2`).

**Same input, same answer.** With the same vulnerability data and the same matching
options, a rematch produces exactly the report a fresh scan of the image would, apart
from `metadata.scan_id` and the timestamps. The test suite checks this on synthetic
images (including hostile and broken ones) and it was checked on real Debian, Alpine,
Rocky Linux and UBI images.

**Where the inventory comes from.** The report keeps a small `inventory` section (see
[Outputs](outputs.md#native-report-schema-23)): warnings and limitations raised while
reading the target, and the supply-chain facts only the target can tell. Its
`inventory.scan_id` and `inventory.tool_version` name the scan that read the image, so a
rematched report shows how old its inventory is. Reports written before schema 2.3 have
no inventory; scan those images once more.

**Version changes.** A newer Startup-SBOM may read images better. A rematch of an
inventory taken by another version works but adds a warning; scan the image again to
pick up the improvements.

## `scan --result-cache`

```bash
startup-sbom scan oci-archive:app.tar --result-cache -f sarif -o out/
```

The first scan of an image runs in full and stores its native report. Later scans of the
same content, with the same tool version and the same *inventory* options, load that
report and rematch it. Matching options are not part of the key: a cached inventory is
always matched with the options and vulnerability data of the current run.

| Target | Identified by | What a cache hit skips |
|---|---|---|
| `tar:`, `oci-archive:`, `docker-archive:` file, auto-detected archive | SHA-256 of the file | opening the archive and every inventory stage |
| `oci-dir:`, `docker-archive:` directory, `registry:`, `docker-image:` and other engine images | image manifest digest (config digest when there is no manifest) | every inventory stage; the image is still pulled, opened or exported to learn its digest |
| `dir:`, `host:`, running containers | not cached: their content can change under the same name | nothing |

The inventory options are `--no-language-packages`, `--no-link-analysis`,
`--integrity`, `--mode`, `--platform` and the content of the `--boot-timing` file.
Changing any of them is a cache miss. The target scheme is part of the key too, since
one file reads differently as `tar:` and as `docker-archive:`.

A scan whose inventory stages did not all complete is not stored, so a transient failure
never sticks. Failures in matching stages do not matter: they are re-run next time.

**Where the cache lives.** Under `results/` in the cache directory
(`STARTUP_SBOM_CACHE_DIR`, by default the per-user cache directory, for example
`~/.cache/startup-sbom/results/`). Entries are owner-only files, one per key, pruned after
30 days without use or when there are more than 512. Delete the directory to clear it.
Anyone who can write to it can plant an inventory, so keep it private; see
[SECURITY.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md).

## Library use

```python
from startup_sbom.context import ScanOptions
from startup_sbom.pipeline import rematch, scan
from startup_sbom.report.native import load_report

fresh = rematch(load_report("inventory/report.json"), ScanOptions(offline=True))
cached = scan("oci-archive:app.tar", ScanOptions(result_cache=True))
```

`rematch()` never modifies the report it is given and never touches the target: its
filesystem is a stand-in that raises on any read, so a stage that tried would fail
loudly instead of quietly giving a different answer.
