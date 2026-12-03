"""Write seed corpora for the fuzz harnesses, built with the test-suite builders.

    python fuzz/make_seeds.py OUT_DIR          # <harness>_seed_corpus.zip per harness
    python fuzz/make_seeds.py --dirs OUT_DIR   # OUT_DIR/<harness>/ for a local run

The zip names are the ones ClusterFuzzLite and OSS-Fuzz pick up next to each
fuzzer. No binary seed is checked in: ELF files come from
``tests/binaries/elfbuilder.py``, rpm headers and databases from
``tests/pkgdb/rpm_encode.py`` and tar layers from ``tests/fsbuilder.py``.

Harnesses that read a selector with ``FuzzedDataProvider.ConsumeIntInRange``
take it from the *last* byte, so seeds put the selector there.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import zipfile
from pathlib import Path

# the builders are importable the same way tests/conftest.py makes them importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests" / "binaries"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))

from elfbuilder import (
    EM_386,
    EM_AARCH64,
    EM_PPC64,
    ET_EXEC,
    build_elf,
    build_id_note,
    dlopen_note,
    exe,
    lib,
    package_note,
)

from fsbuilder import Dir, File, Spec, Symlink, Whiteout, build_tar
from pkgdb.rpm_encode import (
    build_bdb,
    build_ndb,
    pgp_v4_signature,
    pubkey_header,
    rpm_header,
)
from startup_sbom.pkgdb.rpm import header as rpmtag

#: Fixed timestamp so the same builders always give the same zip bytes.
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)
#: ``ConsumeUnicodeNoSurrogates`` reads UTF-16 when the first byte is 2.
_UTF16_MARKER = b"\x02"


class SeedCorpus:
    """Named seed inputs for one harness."""

    def __init__(self, harness: str) -> None:
        self.harness = harness
        self.seeds: dict[str, bytes] = {}

    def add(self, name: str, data: bytes) -> None:
        self.seeds[name] = data

    def add_selected(self, name: str, selector: int, payload: bytes) -> None:
        """Add a seed for a harness that reads a selector from the last byte."""
        self.add(name, payload + bytes([selector]))

    def write(self, out_dir: Path, *, as_dir: bool = False) -> Path:
        """Write ``<harness>_seed_corpus.zip`` (or a ``<harness>/`` directory) to ``out_dir``."""
        out_dir.mkdir(parents=True, exist_ok=True)
        if as_dir:
            target = out_dir / self.harness
            target.mkdir(exist_ok=True)
            for name, data in self.seeds.items():
                (target / name).write_bytes(data)
            return target
        target = out_dir / f"{self.harness}_seed_corpus.zip"
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in sorted(self.seeds.items()):
                zf.writestr(zipfile.ZipInfo(name, _ZIP_DATE), data)
        return target


def elf_corpus() -> SeedCorpus:
    corpus = SeedCorpus("fuzz_elf")
    notes = [
        dlopen_note([{"soname": ["libz.so.1"], "priority": "required", "feature": "zlib"}]),
        package_note({"type": "deb", "name": "demo", "version": "1.0", "os": "debian"}),
        build_id_note(bytes(range(20))),
    ]
    corpus.add("exe", exe(["libc.so.6", "libssl.so.3"], runpath="$ORIGIN/../lib"))
    corpus.add("lib", lib("libdemo.so.1", ["libc.so.6"], rpath="/opt/demo/lib"))
    corpus.add("notes", exe(notes=notes))
    corpus.add("go", build_elf(e_type=ET_EXEC, sections={".go.buildinfo": b"\xff Go buildinf:"}))
    corpus.add("elf32_be", build_elf(bits=32, little=False, machine=EM_PPC64, needed=["libc.so"]))
    corpus.add("elf32_le", build_elf(bits=32, machine=EM_386, interp="/lib/ld-linux.so.2"))
    corpus.add("no_sections", build_elf(machine=EM_AARCH64, section_headers=False, notes=notes))
    # the JSON note decoders see the raw input too
    corpus.add("dlopen_json", notes[0].desc)
    corpus.add("package_json", notes[1].desc)
    return corpus


def rpm_corpus() -> SeedCorpus:
    from fuzz_rpm import MODES

    corpus = SeedCorpus("fuzz_rpm")
    headers = [
        rpm_header(
            "openssl-libs",
            "3.0.7",
            "27.el9",
            epoch=1,
            sourcerpm="openssl-3.0.7-27.el9.src.rpm",
            files=[
                ("/etc/pki/tls", 0o40755, "", 0),
                ("/etc/pki/tls/openssl.cnf", 0o100644, "ab" * 32, rpmtag.RPMFILE_CONFIG),
                ("/usr/lib64/libssl.so.3", 0o100755, "cd" * 32, 0),
            ],
            filestates=[0, 0, 0],
            provides=["libssl.so.3()(64bit)", "openssl-libs"],
            requires=["rpmlib(CompressedFileNames)", "libc.so.6()(64bit)", "(foo if bar)"],
            signature=pgp_v4_signature(key_id=b"\x01" * 8, fingerprint=b"\x02" * 20),
        ),
        rpm_header("bash", "5.1.8", "6.el9", summary=b"\xff\xfe latin-1", digest_algo=None),
        pubkey_header("fd431d51", "Red Hat, Inc. (release key 2) <security@redhat.com>"),
    ]
    mode = {name: index for index, name in enumerate(MODES)}
    for i, blob in enumerate(headers):
        corpus.add_selected(f"header_{i}", mode["header"], blob)
    corpus.add_selected("bdb_le", mode["bdb"], build_bdb(headers))
    corpus.add_selected("bdb_be", mode["bdb"], build_bdb(headers, big_endian=True))
    corpus.add_selected("bdb_4k", mode["bdb"], build_bdb(headers, pagesize=4096))
    corpus.add_selected("ndb", mode["ndb"], build_ndb(headers))
    return corpus


#: One sample per text parser, keyed by the names in ``fuzz_text_parsers.TARGETS``.
TEXT_SAMPLES: dict[str, str] = {
    "dpkg_status": (
        "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9+deb12u4\n"
        "Architecture: amd64\nSource: glibc (2.36-9)\nDepends: libgcc-s1\n"
        "Description: GNU C Library\n shared libraries\n .\n more\n\n"
        "Package: zlib1g\nStatus: deinstall ok config-files\nVersion: 1:1.2.13\n"
    ),
    "apk_installed": (
        "C:Q1abc=\nP:musl\nV:1.2.4-r2\nA:x86_64\nL:MIT\no:musl\nm:Maintainer <m@x>\n"
        "D:so:libc.musl\np:so:libc.musl-x86_64.so.1=1\nF:lib\nR:ld-musl-x86_64.so.1\n"
        "a:0:0:755\nZ:Q1def=\n\nP:busybox\nV:1.36.1-r5\n"
    ),
    "alpm_desc": (
        "%NAME%\nbash\n\n%VERSION%\n5.2.026-2\n\n%ARCH%\nx86_64\n\n"
        "%DEPENDS%\nreadline>=7.0\nglibc\n\n%LICENSE%\nGPL-3.0-or-later\n"
    ),
    "alpm_mtree": (
        "#mtree\n/set type=file uid=0 gid=0 mode=644\n"
        "./usr/bin/bash time=1.0 mode=755 size=1 sha256digest=" + "a" * 64 + "\n"
        "./etc/with\\040space md5digest=" + "b" * 32 + "\n./usr type=dir\n"
    ),
    "unit_file": (
        "﻿[Unit]\nDescription=Demo\nAfter=network.target\n\n[Service]\n"
        "ExecStart=/usr/bin/demo --flag \\\n  --more\n# comment\n; other\n"
        "User=nobody\nNoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
        "\n[Install]\nWantedBy=multi-user.target\n"
    ),
    "exec_line": "-@+!/usr/bin/env \"a b\" 'c' \\x41 ; :/bin/true ${VAR} $VAR",
    "unit_name": "getty@tty1.service",
    "bool": " On ",
    "ListenStream": "[::1]:8080%lo",
    "ListenDatagram": "0.0.0.0:53",
    "ListenSequentialPacket": "vsock:2:1234",
    "ListenNetlink": "kobject-uevent 1",
    "ListenFIFO": "/run/demo.fifo",
    "ListenSpecial": "/dev/kmsg",
    "ListenMessageQueue": "/demo",
    "ListenUSBFunction": "/dev/usb-ffs/demo",
    "ListenStream_mptcp_loopback": "127.0.0.1:443",
}


def text_corpus() -> SeedCorpus:
    from fuzz_text_parsers import TARGETS

    corpus = SeedCorpus("fuzz_text_parsers")
    for index, (name, _parse) in enumerate(TARGETS):
        payload = _UTF16_MARKER + TEXT_SAMPLES[name].encode("utf-16-le")
        corpus.add_selected(name, index, payload)
    return corpus


#: Small root filesystems covering the tar index: links, whiteouts, xattrs, setuid.
TAR_SPECS: dict[str, Spec] = {
    "rootfs": {
        "/etc/os-release": 'ID=debian\nVERSION_ID="12"\n',
        "/usr/bin/demo": File(exe(), mode=0o4755),
        "/usr/bin/ping": File(b"", mode=0o755, xattrs={"security.capability": b"\x01" * 20}),
        "/bin": Symlink("usr/bin"),
        "/lib": Symlink("/usr/lib"),
        "/var/empty": Dir(),
    },
    "whiteouts": {"/etc/gone": Whiteout(), "/opt/.wh..wh..opq": "", "/opt/new": "x"},
    "symlink_loop": {"/a": Symlink("b"), "/b": Symlink("/a"), "/c/d": Symlink("../../../etc")},
}


def tar_corpus(workdir: Path) -> SeedCorpus:
    corpus = SeedCorpus("fuzz_tar")
    for name, spec in TAR_SPECS.items():
        corpus.add(name, build_tar(workdir / f"{name}.tar", spec).read_bytes())
    return corpus


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("--dirs", action="store_true", help="write plain directories, not zips")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory() as tmp:
        corpora = [elf_corpus(), rpm_corpus(), text_corpus(), tar_corpus(Path(tmp))]
    for corpus in corpora:
        target = corpus.write(args.out_dir, as_dir=args.dirs)
        print(f"{target}: {len(corpus.seeds)} seeds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
