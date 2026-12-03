"""Fuzz the rpmdb readers: header index, BDB and NDB containers, header_to_info().

The last input byte picks a mode from ``MODES``; the rest is the payload.

Contract:

* ``Header(blob)`` may raise ``HeaderError`` only (it validates the index and
  region up front; its accessors never raise).
* ``iter_bdb_blobs`` / ``iter_ndb_blobs`` may raise ``ParseError`` only, for a
  file that is not a usable database. Blobs yielded before the error are still
  decoded, so a database that breaks half-way is covered too.
* ``header_to_info`` must never raise for a header that parsed
  (``tests/pkgdb/test_rpm.py::test_random_mutations_never_crash``). ``RpmDatabase``
  also isolates each header with a broad ``except``, but that is a safety net,
  not the contract.
"""

import contextlib
import io
import sys

import atheris

with atheris.instrument_imports():
    from startup_sbom.errors import ParseError
    from startup_sbom.pkgdb.rpm.bdb import iter_bdb_blobs
    from startup_sbom.pkgdb.rpm.header import Header, HeaderError
    from startup_sbom.pkgdb.rpm.ndb import iter_ndb_blobs
    from startup_sbom.pkgdb.rpm.reader import header_to_info

#: Input modes; ``fuzz/make_seeds.py`` uses the same order.
MODES = ("header", "bdb", "ndb")


def ignore_warning(_msg: str) -> None:
    """Broken input is expected to warn; the warnings themselves are not checked."""


def header_blobs(mode: str, payload: bytes) -> list[bytes]:
    """The header blobs to decode: the payload itself, or what a container yields."""
    if mode == "header":
        return [payload]
    reader = iter_bdb_blobs if mode == "bdb" else iter_ndb_blobs
    blobs: list[bytes] = []
    with contextlib.suppress(ParseError):
        # extend() keeps the blobs yielded before a ParseError
        blobs.extend(reader(io.BytesIO(payload), len(payload), ignore_warning))
    return blobs


def fuzz_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    mode = MODES[fdp.ConsumeIntInRange(0, len(MODES) - 1)]
    for blob in header_blobs(mode, fdp.ConsumeBytes(fdp.remaining_bytes())):
        try:
            header = Header(blob)
        except HeaderError:
            continue
        header_to_info(header, os_info=None, location="/fuzz", backend="fuzz", warn=ignore_warning)


def main() -> None:
    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
