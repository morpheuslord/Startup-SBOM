# Rematch and Result Cache

New CVEs are published every day, but the images you run change far less often. Reading
an image again just to check it against today's advisories wastes most of the scan.
Startup-SBOM splits the work so you don't have to:
`startup-sbom rematch REPORT.json` re-checks a stored report against current
vulnerability data without the image.

It re-runs vulnerability matching, EPSS/KEV enrichment, the end-of-life check,
supply-chain blast radius, threat reversal with SSVC, intel prefetch (if asked) and
attack chains. They skip everything that reads the target: OS identification, package
databases, services, executables and libraries, language packages and repository
provenance.

## `startup-sbom rematch`

```bash
# once, when the image is built
startup-sbom scan docker-archive:app.tar -f json -o inventory/

# every day after that, with no access to the image
startup-sbom rematch inventory/report.json -f json -f sarif -o today/ --fail-on high
```

`rematch` takes the matching options of `scan` (`--offline`, `--sources`, `--no-epss`,
`--no-kev`, `--no-derivative-fallback`, `--no-eol`, `--prefetch-intel`,
`--no-cvss-impact-gate`, `--vex-unreachable-not-affected`), the output options
(`-f`, `-o`, `--cdx-spec`) and `--fail-on`, `-q`, `-v`, `--debug`. Exit codes are the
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

## Library use

```python
from startup_sbom.context import ScanOptions
from startup_sbom.pipeline import rematch
from startup_sbom.report.native import load_report

fresh = rematch(load_report("inventory/report.json"), ScanOptions(offline=True))
```

`rematch()` never modifies the report it is given and never touches the target: its
filesystem is a stand-in that raises on any read, so a stage that tried would fail
loudly instead of quietly giving a different answer.
