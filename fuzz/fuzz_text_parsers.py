"""Fuzz the line-oriented text parsers (dpkg, apk, alpm, systemd units and sockets).

The last input byte picks a parser from ``TARGETS``; the rest is decoded as text.

Contract: no parser may raise, whatever the text. None of them has a ``raise``
statement; they skip what they cannot read (dpkg/apk/alpm databases, mtree
specs, unit files, ``Exec*=`` and ``Listen*=`` values, unit names, booleans).
So unlike the binary readers, even ``StartupSBOMError`` counts as a finding.
"""

import functools
import sys
from collections.abc import Callable

import atheris

with atheris.instrument_imports():
    from startup_sbom.initsys.systemd.parser import (
        parse_bool,
        parse_exec,
        parse_unit_name,
        parse_unit_text,
    )
    from startup_sbom.initsys.systemd.sockets import LISTEN_KEYS, parse_listen
    from startup_sbom.pkgdb.alpm import parse_desc, parse_mtree
    from startup_sbom.pkgdb.apk import parse_installed
    from startup_sbom.pkgdb.dpkg import parse_deb822

#: ``(name, parser)`` pairs; ``fuzz/make_seeds.py`` looks seeds up by name.
TARGETS: tuple[tuple[str, Callable[[str], object]], ...] = (
    ("dpkg_status", lambda text: list(parse_deb822(text))),
    ("apk_installed", parse_installed),
    ("alpm_desc", parse_desc),
    ("alpm_mtree", parse_mtree),
    ("unit_file", parse_unit_text),
    ("exec_line", parse_exec),
    ("unit_name", parse_unit_name),
    ("bool", parse_bool),
    *((key, functools.partial(parse_listen, key, source="fuzz")) for key in LISTEN_KEYS),
    (
        "ListenStream_mptcp_loopback",
        functools.partial(
            parse_listen, "ListenStream", source="fuzz", socket_protocol="mptcp", loopback_only=True
        ),
    ),
)


def fuzz_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    _name, parse = TARGETS[fdp.ConsumeIntInRange(0, len(TARGETS) - 1)]
    parse(fdp.ConsumeUnicodeNoSurrogates(fdp.remaining_bytes()))


def main() -> None:
    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
