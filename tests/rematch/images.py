"""Root filesystems and frozen vulnerability data for the rematch / result-cache tests.

Each image exercises a different part of the inventory a rematch has to carry:
usr-merge symlinks (recorded path resolutions), shared-library links and setuid
binaries (the supply-chain graph and attack chains), unmanaged code and
third-party repositories (provenance findings read from the target), embedded
language packages, and a few hostile or plain broken layouts.
"""

from __future__ import annotations

import gzip
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from binaries.elfbuilder import exe, lib
from fsbuilder import Dir, File, Spec, Symlink
from startup_sbom.models import Report
from startup_sbom.net import HttpClient
from startup_sbom.report.native import canonical
from vulns.helpers import DATA, FakeOsv, Router, load_records

OPENSSL = "3.0.11-1~deb12u2"
RLO = chr(0x202E)  # right-to-left override

DPKG_STATUS = f"""\
Package: libc6
Status: install ok installed
Architecture: amd64
Source: glibc
Version: 2.36-9+deb12u7
Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>

Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: {OPENSSL}
Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>
Depends: libc6 (>= 2.34)

Package: openssl
Status: install ok installed
Architecture: amd64
Version: {OPENSSL}
Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>
Depends: libssl3 (>= 3.0.9), libc6

Package: openssh-server
Status: install ok installed
Architecture: amd64
Source: openssh
Version: 1:9.2p1-2+deb12u3
Maintainer: Debian OpenSSH Maintainers <debian-ssh@lists.debian.org>
Depends: libssl3 (>= 3.0.0), libc6

Package: passwd
Status: install ok installed
Architecture: amd64
Source: shadow
Version: 1:4.13+dfsg1-1
Maintainer: Shadow package maintainers <pkg-shadow-devel@lists.alioth.debian.org>

Package: thirdparty-agent
Status: install ok installed
Architecture: amd64
Version: 2.4.1
Maintainer: Example Corp <ops@example.test>
"""

LIBDIR = "/usr/lib/x86_64-linux-gnu"
SSHD = exe(("libssl.so.3", "libc.so.6"))
LIBSSL = lib("libssl.so.3", ("libcrypto.so.3", "libc.so.6"))
LIBCRYPTO = lib("libcrypto.so.3", ("libc.so.6",))
LIBC = lib("libc.so.6")
LDSO = lib("ld-linux-x86-64.so.2")

SSH_UNIT = """\
[Unit]
Description=OpenBSD Secure Shell server
[Service]
ExecStart=/usr/sbin/sshd -D
[Install]
WantedBy=multi-user.target
"""

AGENT_UNIT = """\
[Service]
ExecStart=/opt/agent/bin/agentd --listen 0.0.0.0:9100
User=nobody
[Install]
WantedBy=multi-user.target
"""

DEBIAN: Spec = {
    "/etc/os-release": (
        'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'
        "VERSION_CODENAME=bookworm\n"
    ),
    "/bin": Symlink("usr/bin"),
    "/sbin": Symlink("usr/sbin"),
    "/lib": Symlink("usr/lib"),
    "/lib64": Symlink("usr/lib64"),
    "/var/lib/dpkg/status": DPKG_STATUS,
    "/var/lib/dpkg/info/libc6:amd64.list": (
        "/lib/x86_64-linux-gnu/libc.so.6\n/lib64/ld-linux-x86-64.so.2\n"
    ),
    "/var/lib/dpkg/info/libssl3:amd64.list": (
        "/usr/lib/x86_64-linux-gnu/libssl.so.3\n/usr/lib/x86_64-linux-gnu/libcrypto.so.3\n"
    ),
    "/var/lib/dpkg/info/openssh-server.list": "/usr/sbin/sshd\n/lib/systemd/system/ssh.service\n",
    "/var/lib/dpkg/info/passwd.list": "/bin/passwd\n",
    "/var/lib/dpkg/info/thirdparty-agent.list": "/usr/share/doc/thirdparty-agent/README\n",
    "/etc/ld.so.conf": "include /etc/ld.so.conf.d/*.conf\n",
    "/etc/ld.so.conf.d/x86_64-linux-gnu.conf": f"/lib/x86_64-linux-gnu\n{LIBDIR}\n",
    f"{LIBDIR}/libc.so.6": File(LIBC, mode=0o755),
    f"{LIBDIR}/libssl.so.3": File(LIBSSL, mode=0o644),
    f"{LIBDIR}/libcrypto.so.3": File(LIBCRYPTO, mode=0o644),
    "/usr/lib64/ld-linux-x86-64.so.2": File(LDSO, mode=0o755),
    "/usr/sbin/sshd": File(SSHD, mode=0o755),
    "/usr/bin/passwd": File(exe(("libc.so.6",)), mode=0o4755),
    "/usr/lib/systemd/systemd": File(exe(("libc.so.6",)), mode=0o755),
    "/usr/sbin/init": Symlink("/usr/lib/systemd/systemd"),
    "/usr/lib/systemd/system/ssh.service": SSH_UNIT,
    "/etc/systemd/system/multi-user.target.wants/ssh.service": Symlink(
        "/lib/systemd/system/ssh.service"
    ),
    "/etc/ssh/sshd_config": "Port 22\nListenAddress 0.0.0.0\n",
    "/etc/systemd/system/agent.service": AGENT_UNIT,
    "/etc/systemd/system/multi-user.target.wants/agent.service": Symlink(
        "/etc/systemd/system/agent.service"
    ),
    "/opt/agent/bin/agentd": File(exe(("libssl.so.3", "libc.so.6")), mode=0o755),
    "/etc/apt/sources.list.d/debian.sources": (
        "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm\n"
        "Components: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n"
    ),
    "/etc/apt/sources.list.d/example.list": (
        "deb [trusted=yes] https://packages.example.test/apt stable main\n"
    ),
    "/usr/lib/python3/dist-packages/Jinja2-3.1.2.dist-info/METADATA": (
        "Metadata-Version: 2.1\nName: Jinja2\nVersion: 3.1.2\n"
    ),
    "/usr/lib/python3/dist-packages/Jinja2-3.1.2.dist-info/RECORD": ("jinja2/__init__.py,,\n"),
    "/var/empty": Dir(),
}

ALPINE: Spec = {
    "/etc/os-release": 'ID=alpine\nVERSION_ID=3.19.1\nPRETTY_NAME="Alpine Linux v3.19"\n',
    "/lib/apk/db/installed": (
        "P:musl\nV:1.2.4_git20230717-r4\nA:x86_64\no:musl\n"
        "m:Natanael Copa <ncopa@alpinelinux.org>\n"
        "F:lib\nR:ld-musl-x86_64.so.1\nR:libc.musl-x86_64.so.1\n\n"
        "P:libssl3\nV:3.1.4-r0\nA:x86_64\no:openssl\n"
        "m:Ariadne Conill <ariadne@dereferenced.org>\n"
        "F:lib\nR:libssl.so.3\n\n"
        "P:openssl\nV:3.1.4-r0\nA:x86_64\no:openssl\n"
        "m:Ariadne Conill <ariadne@dereferenced.org>\n"
        "F:usr/bin\nR:openssl\n\n"
        "P:nginx\nV:1.24.0-r15\nA:x86_64\no:nginx\nm:Jakub Jirutka <jakub@jirutka.cz>\n"
        "F:usr/sbin\nR:nginx\n\n"
    ),
    "/lib/ld-musl-x86_64.so.1": File(lib("libc.musl-x86_64.so.1"), mode=0o755),
    "/lib/libc.musl-x86_64.so.1": Symlink("ld-musl-x86_64.so.1"),
    "/lib/libssl.so.3": File(lib("libssl.so.3", ("libc.musl-x86_64.so.1",))),
    "/usr/bin/openssl": File(
        exe(("libssl.so.3", "libc.musl-x86_64.so.1"), interp="/lib/ld-musl-x86_64.so.1"),
        mode=0o755,
    ),
    "/usr/sbin/nginx": File(
        exe(("libssl.so.3", "libc.musl-x86_64.so.1"), interp="/lib/ld-musl-x86_64.so.1"),
        mode=0o755,
    ),
    "/sbin/openrc": File(exe(()), mode=0o755),
    "/etc/init.d/nginx": (
        "#!/sbin/openrc-run\ncommand=/usr/sbin/nginx\ncommand_args='-g daemon off;'\n"
    ),
    "/etc/runlevels/default/nginx": Symlink("/etc/init.d/nginx"),
    "/etc/apk/repositories": "https://dl-cdn.alpinelinux.org/alpine/v3.19/main\n",
}

#: Hostile strings, loops, dangling links, duplicates and truncated binaries.
HOSTILE: Spec = {
    "/etc/os-release": (
        'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian \x1b[31mred\x1b[0m ' + RLO + 'hidden"\n'
    ),
    "/var/lib/dpkg/status": (
        "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\n"
        f"Version: {OPENSSL}\nDescription: \x1b]8;;http://evil.test\x07click\x1b]8;;\x07\n\n"
        "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\n"
        f"Version: {OPENSSL}\nMaintainer: duplicate stanza\n\n"
        "Package: weırd-näme\nStatus: install ok installed\nArchitecture: amd64\n"
        "Version: 1.0\n\n"
        "garbage line without a colon\n\n"
        "Package: half\nStatus: deinstall ok config-files\nVersion: 0\n"
    ),
    "/var/lib/dpkg/info/openssl.list": (
        "/usr/bin/openssl\n/usr/bin/../bin/openssl\n/../../../etc/shadow\n/usr/bin/loop\n"
    ),
    "/usr/bin/openssl": File(b"\x7fELF\x02\x01\x01" + b"\x00" * 9, mode=0o755),  # truncated
    "/usr/bin/loop": Symlink("loop"),
    "/usr/bin/dangling": Symlink("/nowhere/at/all"),
    "/usr/bin/escape": Symlink("../../../../../../etc/passwd"),
    "/etc/systemd/system/evil.service": (
        "[Service]\nExecStart=/usr/bin/dangling --flag\nExecStartPre=/usr/bin/loop\n"
        "ExecStart=/usr/bin/escape\nUser=\x1b[2Jroot\n[Install]\nWantedBy=multi-user.target\n"
    ),
    "/etc/systemd/system/multi-user.target.wants/evil.service": Symlink(
        "/etc/systemd/system/evil.service"
    ),
    "/etc/systemd/system/broken.service": "[Service\nExecStart=\n\x00\x01\x02",
    "/etc/systemd/system/multi-user.target.wants/broken.service": Symlink(
        "/etc/systemd/system/broken.service"
    ),
    "/etc/systemd/system/multi-user.target.wants/missing.service": Symlink(
        "/etc/systemd/system/missing.service"
    ),
    "/usr/local/bin/space name ☃": File(exe(("libnotthere.so.9",)), mode=0o4755),
    "/etc/ld.so.conf": "include /etc/ld.so.conf\n/usr/../usr/lib\n",
}

#: Library directories that resolve in circles: path recording must cope.
LOOPY: Spec = {
    "/etc/os-release": 'ID=debian\nVERSION_ID="12"\n',
    "/lib": Symlink("/lib"),
    "/usr/lib": Symlink("../lib"),
    "/lib64": Symlink("usr/lib64"),
    "/var/lib/dpkg/status": (
        "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9\n"
    ),
    "/var/lib/dpkg/info/libc6:amd64.list": "/lib/x86_64-linux-gnu/libc.so.6\n",
    "/usr/sbin/daemon": File(exe(("libc.so.6",)), mode=0o755),
    "/etc/systemd/system/daemon.service": "[Service]\nExecStart=/usr/sbin/daemon\n",
    "/etc/systemd/system/multi-user.target.wants/daemon.service": Symlink(
        "/etc/systemd/system/daemon.service"
    ),
}

#: Services and binaries but no package database: nothing can be attributed.
NO_DATABASE: Spec = {
    "/etc/os-release": "ID=alpine\nVERSION_ID=3.19.1\n",
    "/usr/sbin/app": File(exe(("libc.musl-x86_64.so.1",)), mode=0o755),
    "/sbin/openrc": File(exe(()), mode=0o755),
    "/etc/init.d/app": "#!/sbin/openrc-run\ncommand=/usr/sbin/app\n",
    "/etc/runlevels/default/app": Symlink("/etc/init.d/app"),
}

#: Absolutely nothing.
EMPTY: Spec = {}

IID = "i-0123456789abcdef0"

#: DEBIAN on an EC2 instance: identity hints for the cloud-credential chain step (R13).
CLOUD: Spec = {
    **DEBIAN,
    "/var/lib/cloud/data/instance-id": f"{IID}\n",
    "/var/lib/cloud/data/result.json": '{"v1": {"datasource": "DataSourceEc2Local"}}',
    f"/var/lib/cloud/instances/{IID}/datasource": "DataSourceEc2Local: DataSourceEc2Local\n",
    "/etc/image-id": 'image_name="debian-12-amd64-20241010"\nimage_version="12"\n',
    "/usr/bin/amazon-ssm-agent": File(b"", mode=0o755),
    "/root/.aws/credentials": "[default]\n",
}

#: Operator VEX for the Debian images: one statement silences, one confirms.
OPENVEX: dict[str, Any] = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "@id": "https://example.test/vex/1",
    "author": "Example Ops",
    "timestamp": "2026-10-01T00:00:00Z",
    "version": 1,
    "statements": [
        {
            "vulnerability": {"name": "CVE-2024-6119"},
            "products": [{"@id": f"pkg:deb/debian/openssl@{OPENSSL}"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
        },
        {
            "vulnerability": {"name": "CVE-2023-5678"},
            "products": [{"@id": f"pkg:deb/debian/openssl@{OPENSSL}"}],
            "status": "affected",
            "action_statement": "upgrade openssl",
        },
    ],
}

IMAGES: dict[str, Spec] = {
    "debian": DEBIAN,
    "cloud": CLOUD,
    "alpine": ALPINE,
    "hostile": HOSTILE,
    "loopy": LOOPY,
    "no-database": NO_DATABASE,
    "empty": EMPTY,
}

EPSS_CSV = (
    b"#model_version:v2026.06.15,score_date:2026-10-09T12:00:22Z\n"
    b"cve,epss,percentile\n"
    b"CVE-2024-6119,0.01234,0.55000\n"
    b"CVE-2023-5678,0.04459,0.91198\n"
    b"CVE-2024-22195,0.00100,0.30000\n"
)


def frozen_osv() -> FakeOsv:
    """OSV.dev answering for the packages of the images above."""
    osv = FakeOsv(load_records())
    for name in ("openssl",):
        osv.add("Debian:12", name, OPENSSL, "DSA-5764-1", "DEBIAN-CVE-2024-6119")
    osv.add("Alpine:v3.19", "openssl", "3.1.4-r0", "ALPINE-CVE-2023-5678")
    osv.add("PyPI", "jinja2", "3.1.2", "GHSA-h5c8-rqwp-cp95")
    return osv


def frozen_intel(osv: FakeOsv | None = None) -> Router:
    """A frozen intel snapshot: OSV, CISA KEV and EPSS; every other host answers 503."""

    def kev(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=(DATA / "kev.json").read_bytes())

    def epss(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/epss_scores-"):
            return httpx.Response(200, content=gzip.compress(EPSS_CSV))
        return httpx.Response(404)

    return Router(
        api_osv_dev=osv or frozen_osv(),
        www_cisa_gov=kev,
        epss_empiricalsecurity_com=epss,
    )


def http_for(cache: Path) -> Callable[[Router], HttpClient]:
    """``router -> HttpClient`` sharing one cache directory and never opening a socket."""

    def make(router: Router) -> HttpClient:
        return HttpClient(cache_dir=cache, retries=0, transport=httpx.MockTransport(router))

    return make


def comparable(report: Report) -> dict[str, Any]:
    """The canonical report minus what legitimately differs between two runs."""
    data = canonical(report).model_dump(mode="json")
    for key in ("scan_id", "started", "finished"):
        data["metadata"].pop(key)
    return data
