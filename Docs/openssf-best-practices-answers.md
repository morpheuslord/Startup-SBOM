# OpenSSF Best Practices answers

Draft answers for the [OpenSSF Best Practices](https://www.bestpractices.dev) self-certification form. The maintainer submits the form while signed in with GitHub; this page gives the answer and the evidence for each question so the form can be filled in from it directly.

* Project entry: <https://www.bestpractices.dev/projects/17430>.
* Criteria text: <https://www.bestpractices.dev/en/criteria/0> (Passing), read on 2026-12-03. The criteria change over time, so compare the ids below with the form before submitting.
* All links point at the `main` branch of <https://github.com/morpheuslord/Startup-SBOM>.
* Fuzzing (`fuzz/`, `.clusterfuzzlite/`, the ClusterFuzzLite workflows), the Scorecard workflow and the signed release assets (`.provenance.sigstore.json`, `.intoto.jsonl`) ship in 2.1.0. Answers that cite them are only true once 2.1.0 is released.
* "Maintainer to confirm" marks the few answers that depend on facts only the maintainer can see (private reports, account settings, open alerts).

## Passing level

### Basics

| Criterion | Status | Justification |
|---|---|---|
| `description_good` | Met | The [README](https://github.com/morpheuslord/Startup-SBOM/blob/main/README.md) opens with what the tool does (static analysis of Linux root filesystems and images: boot-time services, packages, threats, attack chains, supply-chain blast radius) and the problems it solves. The docs site <https://morpheuslord.github.io/Startup-SBOM/> repeats this on its [home page](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/index.md). |
| `interact` | Met | Obtaining: PyPI (`pip install startup-sbom`), GHCR image and GitHub Action, documented in [Docs/integration.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/integration.md). Feedback: [GitHub Issues](https://github.com/morpheuslord/Startup-SBOM/issues) and [Discussions](https://github.com/morpheuslord/Startup-SBOM/discussions). Contributing: [CONTRIBUTING.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md). |
| `contribution` | Met | [CONTRIBUTING.md, "Pull requests"](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#pull-requests): fork, topic branch from `main`, pull request with the [PR template](https://github.com/morpheuslord/Startup-SBOM/blob/main/.github/pull_request_template.md). |
| `contribution_requirements` | Met | CONTRIBUTING.md lists the coding standards (ruff, ruff-format, mypy strict, pre-commit), the [security rules for code changes](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#security-rules-for-code-changes), the [test policy](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#tests) and the CHANGELOG requirement. The PR template turns these into a checklist. |
| `floss_license` | Met | MIT License. |
| `floss_license_osi` | Met | MIT is OSI-approved. |
| `license_location` | Met | [LICENSE](https://github.com/morpheuslord/Startup-SBOM/blob/main/LICENSE) at the repository root. Notices for bundled third-party data are in [src/startup_sbom/data/NOTICE.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/src/startup_sbom/data/NOTICE.md). |
| `documentation_basics` | Met | Docs site <https://morpheuslord.github.io/Startup-SBOM/> built from [Docs/](https://github.com/morpheuslord/Startup-SBOM/tree/main/Docs) with `mkdocs build --strict` in CI: [Introduction](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/introduction.md), [Architecture](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/architecture.md), installation and usage in [Integration](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/integration.md). |
| `documentation_interface` | Met | Inputs: target schemes and CLI options (`startup-sbom --help`, [Introduction](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/introduction.md)), Python API and Action inputs/outputs ([Integration](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/integration.md)). Outputs: every format, the native schema, stable identifiers and exit codes in [Outputs](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/outputs.md); `startup-sbom schema` prints the exact JSON Schema. |
| `sites_https` | Met | github.com, morpheuslord.github.io (GitHub Pages), pypi.org and ghcr.io are all served over HTTPS only. Maintainer to confirm "Enforce HTTPS" is ticked in Settings → Pages. |
| `discussion` | Met | [GitHub Issues](https://github.com/morpheuslord/Startup-SBOM/issues) and [GitHub Discussions](https://github.com/morpheuslord/Startup-SBOM/discussions) (enabled): searchable, URL-addressable, open to anyone with a free account, usable from a standard web browser. |
| `english` | Met | All documentation, code comments and issue templates are in English; reports in English are accepted. |
| `maintained` | Met | Seven releases from 2.0.0 (2026-10-12) to 2.0.6 (2026-11-15), see [CHANGELOG.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/CHANGELOG.md); Dependabot updates are reviewed and merged weekly. |

### Change control

| Criterion | Status | Justification |
|---|---|---|
| `repo_public` | Met | <https://github.com/morpheuslord/Startup-SBOM> |
| `repo_track` | Met | git records every change, its author and its date; changes land through pull requests. |
| `repo_interim` | Met | Work happens on branches and pull requests and is merged to `main` between tagged releases; every interim commit is public. |
| `repo_distributed` | Met | git. |
| `version_unique` | Met | Each release has a unique `X.Y.Z` version in [pyproject.toml](https://github.com/morpheuslord/Startup-SBOM/blob/main/pyproject.toml) and a matching `vX.Y.Z` tag; [release.yml](https://github.com/morpheuslord/Startup-SBOM/blob/main/.github/workflows/release.yml) refuses to publish when the tag and the project version differ. |
| `version_semver` | Met | Semantic Versioning; what counts as a breaking change is defined in the [support policy](https://github.com/morpheuslord/Startup-SBOM/blob/main/Docs/support.md). |
| `version_tags` | Met | Releases are cut only by pushing a `vX.Y.Z` tag ([CONTRIBUTING.md, "Releasing"](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#releasing-maintainers)). |
| `release_notes` | Met | [CHANGELOG.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/CHANGELOG.md) in Keep a Changelog style; the release workflow copies the section for the tag into the GitHub release notes. |
| `release_notes_vulns` | Met | Security fixes are listed under a `### Security` heading with their CVE or GHSA ids (for example 2.0.4 and 2.0.5 in [CHANGELOG.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/CHANGELOG.md)). |

### Reporting

| Criterion | Status | Justification |
|---|---|---|
| `report_process` | Met | Bugs are reported in [GitHub Issues](https://github.com/morpheuslord/Startup-SBOM/issues) using the [bug report template](https://github.com/morpheuslord/Startup-SBOM/blob/main/.github/ISSUE_TEMPLATE/bug_report.md); see [CONTRIBUTING.md, "Reporting bugs"](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#reporting-bugs). |
| `report_tracker` | Met | GitHub Issues. |
| `report_responses` | Met (maintainer to confirm) | CONTRIBUTING.md commits to a first response on new issues. The tracker has few external reports; all issues from the last 12 months are closed. Re-check the numbers on the day of submission. |
| `enhancement_responses` | Met (maintainer to confirm) | Same tracker and commitment, using the [feature request template](https://github.com/morpheuslord/Startup-SBOM/blob/main/.github/ISSUE_TEMPLATE/feature_request.md). |
| `report_archive` | Met | GitHub Issues and Discussions are public and searchable. |
| `vulnerability_report_process` | Met | [SECURITY.md, "Reporting a vulnerability"](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md#reporting-a-vulnerability). |
| `vulnerability_report_private` | Met | GitHub private vulnerability reporting ([new advisory](https://github.com/morpheuslord/Startup-SBOM/security/advisories/new)) or email, both described in SECURITY.md. |
| `vulnerability_report_response` | N/A or Met (maintainer to confirm) | Policy: acknowledgement within 48 hours (SECURITY.md). Choose N/A if no vulnerability report arrived in the last 6 months; otherwise Met if each was answered within 14 days. |

### Quality

| Criterion | Status | Justification |
|---|---|---|
| `build` | Met | `uv build` builds the sdist and wheel with the `uv_build` backend ([pyproject.toml](https://github.com/morpheuslord/Startup-SBOM/blob/main/pyproject.toml)); `docker build` builds the image from the [Dockerfile](https://github.com/morpheuslord/Startup-SBOM/blob/main/Dockerfile). |
| `build_common_tools` | Met | uv / PEP 517, Docker. |
| `build_floss_tools` | Met | uv, Python and Docker/BuildKit are FLOSS. |
| `test` | Met | pytest suite in [tests/](https://github.com/morpheuslord/Startup-SBOM/tree/main/tests) (82 test modules, MIT). How to run it: [CONTRIBUTING.md, "Development setup"](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#development-setup). |
| `test_invocation` | Met | `uv run pytest` (plain `pytest` inside the venv); configured under `[tool.pytest]` in pyproject.toml. |
| `test_most` | Met | Unit tests per subsystem, malformed-input fixtures for every parser, Hypothesis property tests ([tests/explain/test_attribution.py](https://github.com/morpheuslord/Startup-SBOM/blob/main/tests/explain/test_attribution.py)), seeded random-mutation tests for the ELF and rpm parsers, and CI end-to-end scans of real Debian, Alpine and Rocky Linux images. Branch coverage is measured with `uv run pytest --cov`. |
| `test_continuous_integration` | Met | [ci.yml](https://github.com/morpheuslord/Startup-SBOM/blob/main/.github/workflows/ci.yml) runs the suite on every pull request and push to `main` on Linux with Python 3.11 (the oldest supported) and 3.14, and on macOS and Windows with Python 3.14. |
| `test_policy` | Met | [CONTRIBUTING.md, "Tests"](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#tests): new functionality must come with tests in `tests/`, and every bug fix with a regression test. |
| `tests_are_added` | Met | Example: commit `9ee3ea1` (chroot mode, triggers, live progress) added `tests/sandbox/test_sandbox.py`, `tests/threat/test_triggers.py`, `tests/initsys/test_triggers.py` and `tests/test_live_progress.py` with the feature. |
| `tests_documented_added` | Met | The [PR template](https://github.com/morpheuslord/Startup-SBOM/blob/main/.github/pull_request_template.md) checklist: "new behaviour has tests". |
| `warnings` | Met | ruff with a broad rule set (including bandit `S`) and mypy `--strict`, configured in pyproject.toml and run by pre-commit and CI. |
| `warnings_fixed` | Met | The `lint` and `mypy` CI jobs fail on any finding, so `main` carries none. |
| `warnings_strict` | Met | mypy `strict = true`; ruff rule families E, W, F, I, N, UP, B, S, PL, BLE and more; pytest `--strict-markers --strict-config` and `xfail_strict`. |

### Security

| Criterion | Status | Justification |
|---|---|---|
| `know_secure_design` | Met | The maintainer designed 2.x around a written threat model: [SECURITY.md, "Security model"](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md#security-model) (untrusted input, least privilege, root-confined reads, no execution by default, network allow-list, fail-safe offline mode). |
| `know_common_errors` | Met | [CONTRIBUTING.md, "Security rules for code changes"](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md#security-rules-for-code-changes) names the common errors and their mitigations: path traversal and symlink escape, archive extraction, unpickling, XML parsing, shell injection, output injection, secret leakage. |
| `crypto_published` | Met | The tool implements no cryptography of its own. It uses TLS through httpx and the Python `ssl` module (OpenSSL) and SHA-256 from `hashlib`. |
| `crypto_call` | Met | Same: only `ssl`/OpenSSL and `hashlib` are called. |
| `crypto_floss` | Met | OpenSSL, CPython and httpx are FLOSS. |
| `crypto_keylength` | N/A | The tool generates and configures no keys; TLS key sizes are set by the server certificates and the platform's OpenSSL. |
| `crypto_working` | Met | Defaults use SHA-256 and TLS with verification always on ([src/startup_sbom/net.py](https://github.com/morpheuslord/Startup-SBOM/blob/main/src/startup_sbom/net.py)). MD5 and SHA-1 appear only for interoperability, marked `usedforsecurity=False`: checking the digests a package manager recorded ([supplychain/integrity.py](https://github.com/morpheuslord/Startup-SBOM/blob/main/src/startup_sbom/supplychain/integrity.py)) and computing OpenPGP v4 key fingerprints as RFC 4880 requires ([supplychain/repos.py](https://github.com/morpheuslord/Startup-SBOM/blob/main/src/startup_sbom/supplychain/repos.py)). |
| `crypto_weaknesses` | Met | As above. |
| `crypto_pfs` | Met | TLS is negotiated by the default `ssl` context (TLS 1.2+ with ECDHE suites), which gives forward secrecy. |
| `crypto_password_storage` | N/A | The tool stores no passwords. |
| `crypto_random` | Met | The only random value is the delimiter nonce for untrusted text sent to an LLM, made with `secrets.token_hex` ([intel/render.py](https://github.com/morpheuslord/Startup-SBOM/blob/main/src/startup_sbom/intel/render.py)). No keys are generated. |
| `delivery_mitm` | Met | PyPI over HTTPS through Trusted Publishing with PEP 740 attestations; GHCR images with Sigstore-signed provenance; GitHub releases over HTTPS with `.provenance.sigstore.json` and `.intoto.jsonl` assets. See [SECURITY.md, supply chain](https://github.com/morpheuslord/Startup-SBOM/blob/main/SECURITY.md). |
| `delivery_unsigned` | Met | No hash is fetched over plain HTTP; release artefacts are verified with `gh attestation verify` against Sigstore. |
| `vulnerabilities_fixed_60_days` | Met (maintainer to confirm) | Security releases 2.0.4 to 2.0.6 shipped dependency fixes within days, and 2.1.1 patches glob (GHSA-c6wh-w8c3-cv3g, moderate) in the CI-only Codacy tooling a week after the advisory was published. Confirm that no Dependabot, code-scanning or advisory alert of medium or higher severity has been open for more than 60 days. |
| `vulnerabilities_critical_fixed` | Met | Same evidence. |
| `no_leaked_credentials` | Met | No credentials are stored in the repository: PyPI uses Trusted Publishing (OIDC, no token) and workflows use the short-lived `GITHUB_TOKEN`. Strings that look like keys in `tests/sources/` (`AKIAABCDEFGHIJKLMNOP`, a truncated PEM header) are fake values that test secret redaction. |

### Analysis

| Criterion | Status | Justification |
|---|---|---|
| `static_analysis` | Met | [security.yml](https://github.com/morpheuslord/Startup-SBOM/blob/main/.github/workflows/security.yml): CodeQL (Python, JavaScript/TypeScript, Actions), Codacy (Semgrep, Trivy, Checkov, Hadolint) and zizmor; plus ruff `S` rules and mypy in CI. |
| `static_analysis_common_vulnerabilities` | Met | CodeQL runs the `security-extended` query suite; Semgrep and bandit rules target common vulnerability classes. |
| `static_analysis_fixed` | Met | Findings land in GitHub code scanning and are fixed before release (see the 2.0.4 and 2.0.5 entries in CHANGELOG.md). |
| `static_analysis_often` | Met | On every push to `main`, every pull request and weekly. |
| `dynamic_analysis` | Met | Atheris fuzz harnesses in [fuzz/](https://github.com/morpheuslord/Startup-SBOM/tree/main/fuzz) run by ClusterFuzzLite ([.clusterfuzzlite/](https://github.com/morpheuslord/Startup-SBOM/tree/main/.clusterfuzzlite), `cflite-pr.yml` on pull requests and `cflite-batch.yml` daily), plus Hypothesis property tests, seeded mutation tests and the end-to-end image scans in CI. |
| `dynamic_analysis_unsafe` | N/A | Python is memory-safe and the project ships no native extensions of its own. |
| `dynamic_analysis_enable_assertions` | Met | Tests and fuzz harnesses run with Python assertions enabled (never `-O`); the fuzz harnesses treat any exception outside each parser's documented contract as a crash. |
| `dynamic_analysis_fixed` | Met | Fuzz crashes are fixed in `src/` or recorded as a documented contract in the harness, never silenced by widening the allowed exceptions ([CONTRIBUTING.md](https://github.com/morpheuslord/Startup-SBOM/blob/main/CONTRIBUTING.md)). |

## Baseline Level 1

The Baseline series (OSPS Baseline) is a separate form on the same site; do it after Passing. Most Level 1 controls are already covered by the evidence above (public repo, license, SECURITY.md, documentation, contribution guide, release notes, no secrets in the repository, HTTPS delivery). The rest are repository and account settings that only the maintainer can change:

| Baseline control (summary) | What to set |
|---|---|
| Multi-factor authentication for anyone with write or admin access | 2FA on the maintainer GitHub account and on the PyPI account. |
| Primary branch protected from direct pushes | Branch ruleset on `main`: require a pull request before merging and the `ci-ok` check (it sums up every blocking CI job, so matrix changes never strand a required check name) plus the Security workflow's checks. Required approvals 0 while there is one maintainer, 1 once there are two. |
| Primary branch protected from deletion and history rewrites | Same ruleset: block force pushes and deletion. |
| Released assets cannot be changed after release | Settings → General → Releases → immutable releases; cut releases only by pushing tags. |
| CI/CD uses least-privilege, non-persistent credentials | Already done in the workflows (`permissions: {}` at the top, per-job grants, `persist-credentials: false`). Keep the default workflow token read-only in Settings → Actions. |
| Private vulnerability reporting | Keep it enabled in Settings → Code security. |
| Optional: Scorecard branch-protection check | A `SCORECARD_TOKEN` secret (fine-grained PAT, this repository, read-only Administration). |
