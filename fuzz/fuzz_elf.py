"""Fuzz the ELF reader and its FDO note decoders.

Contract: none of the three calls may raise, whatever the input.

* ``parse_elf`` turns every malformed header into ``None`` or partial data
  (module docstring of ``binaries/elf.py``; ``tests/binaries/test_elf.py``).
* ``parse_dlopen_json`` / ``parse_package_json`` decode untrusted note
  descriptors. ``_json_desc`` swallows bad JSON (``ValueError``) and deep
  nesting (``RecursionError``), and the decoders only keep values of the
  expected type, so any exception here is a bug.
"""

import sys

import atheris

with atheris.instrument_imports():
    from startup_sbom.binaries.elf import parse_dlopen_json, parse_elf, parse_package_json


def fuzz_one_input(data: bytes) -> None:
    parse_elf(data)
    parse_dlopen_json(data)
    parse_package_json(data)


def main() -> None:
    atheris.Setup(sys.argv, fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
