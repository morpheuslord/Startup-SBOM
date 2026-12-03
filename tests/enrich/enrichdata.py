"""A small Debian rootfs spec and the SBOM fixtures that describe it.

The fixtures under ``fixtures/`` describe this rootfs the way Syft (CycloneDX 1.6 and
SPDX 2.3), Trivy (CycloneDX 1.5) and a generic SPDX 3.0.1 generator do.  They agree
with the scan on bash, openssh-server, libc6 and tzdata, list a ``ghost`` package
and a file the scan does not inventory, and miss ``zlib1g``, which only the scan has.
"""

from __future__ import annotations

from pathlib import Path

from fsbuilder import File, Symlink
from startup_sbom.context import ScanOptions

FIXTURES = Path(__file__).parent / "fixtures"
ELF = File(b"\x7fELF\x02\x01\x01" + b"\x00" * 9, mode=0o755)

DPKG_STATUS = """\
Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.15-2

Package: openssh-server
Status: install ok installed
Architecture: amd64
Source: openssh
Version: 1:9.2p1-2+deb12u3

Package: libc6
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: glibc
Version: 2.36-9+deb12u4

Package: libc6
Status: install ok installed
Architecture: i386
Multi-Arch: same
Source: glibc
Version: 2.36-9+deb12u4

Package: tzdata
Status: install ok installed
Architecture: all
Version: 2024a-0+deb12u1

Package: zlib1g
Status: install ok installed
Architecture: amd64
Source: zlib
Version: 1:1.2.13.dfsg-1
"""

SITE = "/usr/lib/python3/dist-packages"
ROOT = {
    "/etc/os-release": 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n',
    "/var/lib/dpkg/status": DPKG_STATUS,
    "/var/lib/dpkg/info/openssh-server.list": "/usr/sbin/sshd\n",
    "/var/lib/dpkg/info/bash.list": "/usr/bin/bash\n",
    "/usr/sbin/sshd": ELF,
    "/usr/bin/bash": ELF,
    "/etc/ssh/sshd_config": "Port 22\n",
    "/usr/lib/systemd/systemd": ELF,
    "/sbin/init": Symlink("/usr/lib/systemd/systemd"),
    "/usr/lib/systemd/system/ssh.service": (
        "[Service]\nExecStart=/usr/sbin/sshd -D\n[Install]\nWantedBy=multi-user.target\n"
    ),
    "/etc/systemd/system/multi-user.target.wants/ssh.service": Symlink(
        "/usr/lib/systemd/system/ssh.service"
    ),
    f"{SITE}/requests-2.28.1.dist-info/METADATA": (
        "Metadata-Version: 2.1\nName: requests\nVersion: 2.28.1\nLicense: Apache-2.0\n"
    ),
}

#: Offline, no vulnerability sources: the join and properties are what is tested.
OPTIONS = ScanOptions(offline=True, vuln_sources=(), eol=False, epss=False, kev=False)
