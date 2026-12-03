First run, all 13 pinned images, on a 16-CPU Fedora workstation. Hand-written reading of
the tables above; the numbers themselves are generated.

**Packages.** All three tools reported every package-DB entry with its exact version on
every image, including distroless (`status.d`) and Wolfi. The one *not in DB* entry Trivy
and Grype show on the RPM images is `gpg-pubkey`, a signing key the harness leaves out of
the ground truth. Startup-SBOM falls behind on language packages outside the package DB:

- `node-22-slim`: it misses `yarn`. The image installs Yarn from a tarball under
  `/opt/yarn-v1.22.22/`, outside any `node_modules` tree, and Startup-SBOM's npm cataloguer
  only reads package directories inside a `node_modules` tree. Trivy and Grype both
  read that `package.json`.
- `nginx`: it misses `/usr/share/java/libintl-0.23.1.jar`, which Grype reports as a Maven
  package. The jar has no `pom.properties` and a manifest without name or version, so
  Grype names it from the file name; Startup-SBOM only records archives that carry Maven
  or manifest metadata.
- `postgres-17`: the Go standard library of the bundled `gosu` binary is found by all
  three; only the version spelling differs (`1.24.6`, `v1.24.6`, `go1.24.6`).

**Vulnerability matches.** Outside UBI 9 (below), there is no CVE that Trivy and Grype
both report and Startup-SBOM misses. Every CVE-level identity Trivy reports alone on the
Debian-family images is a Debian security-tracker `TEMP-*` placeholder with no CVE id,
which the other two tools do not report. Grype reports some CVEs alone (14 on
`python-3.12-slim`, whose Python is built from source outside the package DB; 3 on
`redis-7`; 2 on Alpine; 3 on Wolfi; 1–2 elsewhere); these were not checked by hand and are
the first candidates for labelling. On Ubuntu 24.04, Startup-SBOM reports 53 CVEs,
Grype 49 and Trivy 24.

The real gap is **Red Hat UBI 9**: Trivy and Grype report about 350 CVEs, Startup-SBOM 21,
and 335 CVEs found by both others are missed. Every one of those matches is a Red Hat
"affected, no fix yet" or "will not fix" entry. Startup-SBOM matches RHEL through OSV's
Red Hat records, which only carry fixed advisories (RHSA), so a fully patched UBI image
looks clean even though Red Hat lists open CVEs against it. Closing this needs Red Hat's
VEX/CSAF data as a source. Worse, the 21 CVEs Startup-SBOM does report on UBI 9 are PyPI
advisories against Python libraries (`urllib3`, `requests`, `setuptools`, `idna`) that are
installed by RPM; Red Hat backports fixes into those RPMs, so these are likely false
positives (Trivy skips RPM-owned Python packages). Both are tracked as follow-ups.

**Rocky Linux 9** goes the other way: Grype reports 384 CVEs because it matches Rocky
against Red Hat's data including unfixed entries; Trivy (28) and Startup-SBOM (32) use
Rocky's own advisories, which list fixed issues only. Amazon Linux 2023 and Wolfi had no
open matches for Trivy or Startup-SBOM on this date.

**KEV.** None of the three tools reported a CVE from the KEV catalog on any of these
images, so KEV recall has no reference set this month (shown as –), not 100 %.

**Triage.** Base images have no network service and no boot service of their own, so
nothing reaches Attend or Act there. On the application images Startup-SBOM leaves 14
(nginx), 25 (postgres) and 12 (redis) CVEs at Attend, 6–12 % of its raw CVEs; none at
Act. Whether those are the right ones is what the labelling sheet is for.

**Cost.** Trivy is the fastest (0.2–1.1 s) and smallest (108–137 MiB). Startup-SBOM takes
1.6–5 s and 65–186 MiB from its cache, and 2.6–31 s cold, dominated by OSV.dev queries
(UBI 9's 31 s is the first RPM image hitting an empty cache). Grype takes 2–9 s and
198–271 MiB, mostly loading its database.

**False positives.** 162 findings are sampled in `fp-labels.csv` and not yet labelled.
