# Contributing to Startup-SBOM

Thanks for your interest in Startup-SBOM. Bug reports, new package-database or
init-system support, better threat rules and documentation fixes are all welcome.
Please read the [Code of Conduct](CODE_OF_CONDUCT.md) and, for anything
security-sensitive, [SECURITY.md](SECURITY.md) before you start. How the project is run
and who maintains it is described in [GOVERNANCE.md](GOVERNANCE.md) and
[MAINTAINERS.md](MAINTAINERS.md); what stays stable between releases is in the
[support policy](Docs/support.md).

## Reporting bugs

Bugs are reported in [GitHub Issues](https://github.com/morpheuslord/Startup-SBOM/issues)
using the bug report template. Please include the version (`startup-sbom version`), how you
installed it, the target type (`dir:`, `tar:`, `docker-archive:`, ...), the command you ran
and what you expected. A small crafted rootfs or archive that reproduces the problem helps
most; please do not attach real system images that may contain secrets. Feature requests
use the feature request template; open-ended questions go to
[Discussions](https://github.com/morpheuslord/Startup-SBOM/discussions).

Every new issue gets a first response from a maintainer, normally within a week: a
question, a label, a fix, or an explanation of why it will not be changed. Issues stay
public and searchable after they are closed.

Security problems are the exception: report them privately as described in
[SECURITY.md](SECURITY.md), never in a public issue.

## Development setup

The project is managed with [uv](https://docs.astral.sh/uv/) (0.11 or newer; CI
uses 0.13.0). uv installs the right Python for you.

```sh
# install uv: https://docs.astral.sh/uv/getting-started/installation/
git clone https://github.com/morpheuslord/Startup-SBOM
cd Startup-SBOM
uv sync                                   # creates .venv with the dev, test and lint groups
uv run pre-commit install --install-hooks # ruff, ruff-format, mypy, uv lock --check, zizmor
uv run startup-sbom --help
```

Everyday commands:

| Task | Command |
|---|---|
| Run the CLI from source | `uv run startup-sbom scan dir:/path/to/rootfs --offline -o out/` |
| Tests (no network) | `uv run pytest -m "not network"` |
| Tests with coverage | `uv run pytest --cov` |
| Network tests (live OSV etc.) | `uv run pytest -m network` |
| A specific Python | `uv run --python 3.11 pytest` |
| Lint / autofix | `uv run ruff check --fix .` |
| Format | `uv run ruff format .` |
| Type check (strict) | `uv run mypy` |
| All hooks on all files | `uv run pre-commit run --all-files` |
| Build sdist + wheel | `uv build` |
| SBOM of our own dependencies | `uv export --format cyclonedx1.5 --no-dev -o deps.cdx.json` |
| Container image | `docker build -t startup-sbom:dev .` |

### Dependencies

- Add or remove dependencies with `uv add <pkg>` / `uv remove <pkg>` (use
  `--group test|lint|dev` for development-only tools) and commit the updated
  `uv.lock`. CI runs `uv lock --check` and `uv sync --locked`, so a stale lockfile fails.
- Keep runtime dependencies pure Python or with full wheel coverage (Linux, macOS,
  Windows, x86_64 and arm64, newest CPython). Avoid native-only packages.
- Dependabot opens grouped weekly updates with a 7-day cooldown.

## Project layout

```
src/startup_sbom/
  rootfs/      read-only, root-confined VFS (directory + layered tar)
  sources/     target parsing and acquisition (dir, host, tar, docker-archive, oci-*, engines)
  pkgdb/       dpkg, rpm, apk, alpm readers and the file-ownership index
  initsys/     systemd, SysV, OpenRC, runit, s6, supervisord, inittab, entrypoints
  binaries/    ELF reader and loader emulation
  vulns/       OSV, Arch, NVD, EPSS, KEV, version comparators
  threat/      threat reversal and attack-graph engine
  supplychain/ provenance, vendor graph, blast radius, EOL
  report/      JSON, CycloneDX, SPDX, SARIF, VEX, Markdown, HTML, DOT, Mermaid
  cli.py       Typer CLI
tests/         pytest suite; fixtures are generated in-test (tests/fsbuilder.py)
```

## Security rules for code changes

Startup-SBOM treats every scanned filesystem as hostile. Pull requests that touch
target access, acquisition, networking or output must keep these invariants (they
are enforced by review, ruff's bandit rules, banned-API checks and tests):

1. **Never execute, mount, chroot, `sudo` or write into the target.**
2. Read target files only through `RootFS`; never call host `open`, `os.path.realpath`,
   `readlink` or `Path.resolve` on in-image paths. In-image paths are POSIX strings
   handled with `posixpath`.
3. Never extract archives (`tarfile.extractall` is banned); never unpickle; never parse
   untrusted XML with `minidom`.
4. Subprocesses are allowed only for container engines: absolute path from
   `shutil.which`, argv lists, `--` before user input, timeouts, checked exit codes.
5. All HTTP goes through `startup_sbom.net` (HTTPS allow-list, TLS verified, honours
   `--offline`). New data sources must be added to the allow-list deliberately.
6. Escape untrusted strings for every output format; keep output deterministic.
7. Never write secrets or host identity into reports.

If you find a way to break one of these, please report it privately (see SECURITY.md)
instead of opening a public issue.

## Tests

- **Test policy:** new functionality must come with tests in `tests/`, in the folder for the
  subsystem it touches. A pull request that adds behaviour without tests is not merged
  until the tests are there. Cover the good path, bad input, expected errors and odd edge
  cases, not only the happy path.
- Every bug fix comes with a regression test; every new parser comes with fixtures that
  cover malformed input (truncated files, non-UTF-8, huge values, symlink loops).
- Build fixture filesystems in `tmp_path` with `tests/fsbuilder.py`; do not commit dumps
  of real systems. Tests that need real symlinks or POSIX permissions should skip on
  Windows rather than fail.
- Tests needing the internet are marked `@pytest.mark.network` and are excluded in CI.
- CI runs the suite with coverage on Linux with Python 3.14, on Linux with Python 3.11
  (the oldest supported), on macOS and Windows with Python 3.14, and on Linux with
  Python 3.15 (experimental), plus an end-to-end scan of exported Debian, Alpine and
  Rocky Linux images.
- A pull request is merged only once the `ci-ok` check is green. It sums up every
  blocking CI job (lint, mypy, tests, build, e2e, docs, container image and the
  composite action) and fails if any of them failed or was cancelled. A pull request
  without it, because CI never started or is still running, is not merged either.

## Fuzzing

The parsers that read hostile input have [Atheris](https://github.com/google/atheris)
harnesses in `fuzz/`: the ELF reader and its note decoders (`fuzz_elf.py`), the rpmdb
header, BDB and NDB readers (`fuzz_rpm.py`), the dpkg/apk/alpm/systemd text parsers
(`fuzz_text_parsers.py`) and the layered tar filesystem (`fuzz_tar.py`).
[ClusterFuzzLite](https://google.github.io/clusterfuzzlite/) builds them from
`.clusterfuzzlite/`, fuzzes every pull request that touches `src/` or `fuzz/` for five
minutes (`cflite-pr.yml`) and runs every harness for an hour each day (`cflite-batch.yml`).

Run one locally (atheris ships Linux x86_64 wheels only, so it lives in the non-default
`fuzz` group):

```sh
uv run --group fuzz python fuzz/make_seeds.py --dirs .fuzz/corpus   # seeds from the test builders
uv run --group fuzz python fuzz/fuzz_tar.py .fuzz/corpus/fuzz_tar -max_total_time=120
```

A crash writes `crash-<sha>` in the working directory; replay it with
`uv run --group fuzz python fuzz/fuzz_tar.py crash-<sha>`. To try the ClusterFuzzLite build itself,
run `python infra/helper.py build_fuzzers --external $PWD` and then `check_build` from
an [oss-fuzz](https://github.com/google/oss-fuzz) checkout.

To add a harness, create `fuzz/fuzz_<name>.py` with the shape of the existing ones (a
`fuzz_one_input(data: bytes)` function, imports inside `atheris.instrument_imports()`, a
`main()` that calls `atheris.Setup` and `atheris.Fuzz`) and add its seeds to
`fuzz/make_seeds.py`. Seeds always come from the builders in `tests/`; do not check in
binary files. `build.sh` picks up every `fuzz/fuzz_*.py` by itself.

**The exception contract rule.** Each harness docstring says which exceptions the code
under test may raise, and the harness catches exactly those. Confirm a contract in the
source and the tests before you write it down. When the fuzzer finds a crash, decide
explicitly: either it is a bug, so fix it in `src/` and add a regression test in
`tests/`, or it is intended behaviour, so record it in the harness docstring with the
reason. Never widen the caught exceptions just to silence a finding.

## Pull requests

1. Fork, create a topic branch from `main`, and keep the change focused.
2. Add tests in `tests/` for the new behaviour (see [Tests](#tests)), then make sure
   `uv run pre-commit run --all-files` and `uv run pytest -m "not network"` pass.
3. Add an entry under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) for user-visible
   changes.
4. Fill in the pull request template, including the security-model checklist.

Issues and ideas are welcome too: explain the problem you are trying to solve and why it
matters to users. If you would like to add support for another package manager, init
system or image format, open an issue or a discussion first so we can agree on the design.

## Releasing (maintainers)

1. `uv version --bump minor` (or `major` / `patch`, or `--bump rc` for a pre-release).
   Never hand-edit the version in `pyproject.toml`: `uv version` also updates `uv.lock`,
   and a stale lockfile fails every CI job.
2. Move the **Unreleased** entries in `CHANGELOG.md` under a `## [X.Y.Z] - YYYY-MM-DD`
   heading and update `version` / `date-released` in `CITATION.cff`.
3. Merge to `main`, then tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. The `Release` workflow verifies the tag matches `pyproject.toml`, builds once, attests,
   publishes to PyPI via Trusted Publishing (approval required on the `pypi` environment)
   and creates the GitHub release with the dists, a dependency SBOM and the signed
   provenance (`.provenance.sigstore.json` and `.intoto.jsonl`). The `image` job in the
   `CI` workflow publishes the signed multi-arch image to `ghcr.io/morpheuslord/startup-sbom`.

Releases are only cut by pushing a tag. A release made by hand on the Releases page is
left alone by the workflow, so it gets no signed provenance assets.
