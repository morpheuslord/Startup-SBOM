"""Fuzz the layered tar root filesystem: index a hostile layer, then read it back.

Contract:

* ``LayeredTarRootFS(...)`` may raise ``RootFSError`` only: it wraps every
  ``tarfile`` error and enforces the entry cap. Decided as contract, not bug:
  a NUL byte in a member name and a member placed under a symlink loop also
  fail the whole layer with ``RootFSError``, because no real image has either.
* Reads, ``stat`` and ``listdir`` may raise ``StartupSBOMError`` only
  (missing paths, symlink loops, non-directories, read limits are all
  ``RootFSError`` subclasses).
* Any ``OSError`` or ``tarfile`` exception that escapes is a finding. Found and
  fixed so far: ``RecursionError`` on deep paths and on a bare ``.wh.``
  whiteout, ``KeyError`` for a file two levels above a member
  (regression tests in ``tests/test_rootfs.py``).
"""

import atexit
import contextlib
import os
import sys
import tempfile

import atheris

with atheris.instrument_imports():
    from startup_sbom.errors import RootFSError, StartupSBOMError
    from startup_sbom.rootfs import LayerBlob, LayeredTarRootFS

#: Paths every image is probed for, on top of the entries it actually has.
PROBE_PATHS = ("/", "/etc", "/etc/os-release", "/usr/bin", "/bin/sh", "/lib/../lib")
#: How many indexed entries get the stat/listdir/readlink treatment.
MAX_PROBED_ENTRIES = 64


class TarFuzzer:
    """Writes each input to one reused temp file and scans it as a single layer."""

    def __init__(self) -> None:
        fd, self.path = tempfile.mkstemp(prefix="startup-sbom-fuzz-", suffix=".tar")
        os.close(fd)
        atexit.register(os.unlink, self.path)

    def fuzz_one_input(self, data: bytes) -> None:
        with open(self.path, "wb") as f:
            f.write(data)
        try:
            fs = LayeredTarRootFS([LayerBlob(self.path)], max_entries=10_000)
        except RootFSError:
            return
        with fs:
            entries = list(fs.iter_entries())
            for st in entries:
                if st.is_file:
                    with contextlib.suppress(StartupSBOMError):
                        fs.read_bytes(st.path)
            probes = [*PROBE_PATHS, *(st.path for st in entries[:MAX_PROBED_ENTRIES])]
            for path in probes:
                self.probe(fs, path)

    @staticmethod
    def probe(fs: LayeredTarRootFS, path: str) -> None:
        """Exercise the resolver on one path the way the analyzers do."""
        st = fs.try_lstat(path)
        with contextlib.suppress(StartupSBOMError):
            fs.stat(path)
        if st is not None and st.is_symlink:
            with contextlib.suppress(StartupSBOMError):
                fs.readlink(path)
        with contextlib.suppress(StartupSBOMError):
            fs.listdir(path)


def main() -> None:
    atheris.Setup(sys.argv, TarFuzzer().fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
