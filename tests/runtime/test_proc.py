"""ProcReader: /proc/<pid>/maps and /proc/<pid>/cgroup parsing over a fake tree."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from procfake import Proc, build_proc, line

from startup_sbom.sources import host
from startup_sbom.sources.host import MappedFile, ProcReader

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks")

parse = ProcReader.parse_maps
unit_of = ProcReader.unit_of


@pytest.fixture(autouse=True)
def _linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(host, "is_linux", lambda: True)


# --------------------------------------------------------------------------- maps
def test_parse_maps_keeps_executable_file_mappings_once() -> None:
    text = (
        line("/usr/lib/libc.so.6", 100, perms="r--p")
        + line("/usr/lib/libc.so.6", 100)
        + line("/usr/lib/libc.so.6", 100, perms="rw-p")
        + line("/usr/sbin/sshd", 7)
    )
    assert parse(text) == [MappedFile("/usr/lib/libc.so.6", 100), MappedFile("/usr/sbin/sshd", 7)]


def test_parse_maps_deleted_suffix_and_deleted_wins_over_live_duplicate() -> None:
    text = line("/usr/lib/libssl.so.3", 5) + line("/usr/lib/libssl.so.3", 5, deleted=True)
    assert parse(text) == [MappedFile("/usr/lib/libssl.so.3", 5, deleted=True)]


def test_parse_maps_ugly_lines() -> None:
    text = "".join(
        [
            "",
            "\n",
            "this is not a maps line\n",
            "7f00-7f01 r-xp 00000000 00:00 0\n",  # anonymous executable: no path
            "7f00-7f01 r-xp 00000000 00:00 0          [vdso]\n",
            "7f00-7f01 rw-p 00000000 00:00 0          [heap]\n",
            "7f00-7f01 r-xp 00000000 00:00 0          [anon:jit]\n",
            "7f00-7f01 r-xp 00000000 fd:01 zz         /usr/lib/bad-inode.so\n",
            "7f00-7f01 r-xp 00000000 fd:01 -5         /usr/lib/negative.so\n",
            "7f00-7f01 r-xp 00000000 fd:01 0          /usr/lib/zero-inode.so\n",
            "7f00-7f01 r-xp 00000000 fd:01 12         relative/lib.so\n",
            "7f00-7f01 r-xp 00000000 fd:01 13         /usr/lib/nul\x00byte.so\n",
            line("/memfd:jit-cache", 77, deleted=True),
            line("/opt/my app/lib with spaces.so", 21),
            line("/usr/lib/new\\012line.so", 22),  # the kernel escapes newlines as \012
            line("/usr/lib/" + "a" * 4000 + ".so", 23),
            line("/usr/lib/(deleted)", 24),  # a file really named "(deleted)"
            "7f00-7f01 r-xp 00000000 fd:01 25         /usr/lib/truncat",  # no final newline
        ]
    )
    got = {m.path: m for m in parse(text)}
    assert set(got) == {
        "/memfd:jit-cache",
        "/opt/my app/lib with spaces.so",
        "/usr/lib/new\\012line.so",
        "/usr/lib/" + "a" * 4000 + ".so",
        "/usr/lib/(deleted)",
        "/usr/lib/truncat",
    }
    assert got["/memfd:jit-cache"].deleted
    assert not got["/usr/lib/(deleted)"].deleted


@pytest.mark.parametrize("text", ["", "\x00\x00\x00", "- - - - - -\n", "\n" * 1000, "🙃 x y z w v"])
def test_parse_maps_absurd_input(text: str) -> None:
    assert parse(text) == []


# --------------------------------------------------------------------------- cgroup
@pytest.mark.parametrize(
    ("text", "unit"),
    [
        ("0::/system.slice/ssh.service\n", "ssh.service"),
        ("0::/system.slice/system-getty.slice/getty@tty1.service\n", "getty@tty1.service"),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service\n",
            "foo.service",
        ),
        ("0::/user.slice/user-1000.slice/session-3.scope\n", "session-3.scope"),
        ("0::/init.scope\n", "init.scope"),
        ("0::/system.slice/docker-0123abcd.scope\n", "docker-0123abcd.scope"),
        # cgroup v1: the name=systemd hierarchy names the unit
        (
            "12:cpu,cpuacct:/\n11:memory:/system.slice/x.service\n"
            "1:name=systemd:/system.slice/cron.service\n",
            "cron.service",
        ),
        # hybrid: the unified line is "/" but the systemd hierarchy knows the unit
        ("0::/\n1:name=systemd:/system.slice/nginx.service\n", "nginx.service"),
        ("0::/\n", None),
        ("", None),
        ("garbage without colons\n", None),
        ("0::/system.slice/evil;rm -rf ~.service\n", None),
        ("0::/system.slice/../../etc/passwd\n", None),
        ("0::/system.slice/not-a-unit\n", None),
        ("0::" + "/x.slice" * 5000 + "\n", None),
    ],
    ids=lambda v: repr(v)[:40],  # huge inputs: keep test ids under the OS env-var limit
)
def test_unit_of(text: str, unit: str | None) -> None:
    assert unit_of(text) == unit


# --------------------------------------------------------------------------- snapshot
def test_snapshot_reads_processes_and_skips_what_it_must(tmp_path: Path) -> None:
    root = build_proc(
        tmp_path / "proc",
        {
            "812": Proc(
                maps=line("/usr/sbin/sshd", 7) + line("/usr/lib/libssl.so.3", 5),
                comm="sshd",
                cgroup="0::/system.slice/ssh.service\n",
            ),
            "2": Proc(maps="", comm="kthreadd"),  # kernel thread: no mappings
            "4242": Proc(maps=line("/usr/bin/nginx", 9), mnt_ns="mnt:[4026532999]"),
            "77": Proc(has_maps=False),  # exited
            "1234567890123": Proc(maps=line("/usr/bin/x", 3)),  # absurd pid: ignored
        },
    )
    snap = ProcReader(str(root)).snapshot()
    assert [p.pid for p in snap.processes] == [812]
    sshd = snap.processes[0]
    assert (sshd.name, sshd.unit) == ("sshd", "ssh.service")
    assert [m.path for m in sshd.mapped] == ["/usr/sbin/sshd", "/usr/lib/libssl.so.3"]
    assert snap.other_namespace == 1
    assert snap.unreadable == 0
    assert not snap.truncated


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads anything")
def test_snapshot_counts_unreadable_maps(tmp_path: Path) -> None:
    root = build_proc(
        tmp_path / "proc",
        {
            "10": Proc(maps=line("/usr/bin/a", 1), maps_mode=0o000),
            "11": Proc(maps=line("/usr/bin/b", 2)),
        },
    )
    snap = ProcReader(str(root)).snapshot()
    assert [p.pid for p in snap.processes] == [11]
    assert snap.unreadable == 1


def test_snapshot_unknown_namespace_is_assumed_ours(tmp_path: Path) -> None:
    # Without permission to read ns/mnt we cannot tell; the maps read decides.
    root = build_proc(tmp_path / "proc", {"10": Proc(maps=line("/usr/bin/a", 1), mnt_ns=None)})
    assert [p.pid for p in ProcReader(str(root)).snapshot().processes] == [10]


def test_snapshot_sanitises_process_names(tmp_path: Path) -> None:
    evil = "\x1b]0;pwned\x07\u202eevil" + "x" * 500
    root = build_proc(tmp_path / "proc", {"10": Proc(maps=line("/usr/bin/a", 1), comm=evil)})
    name = ProcReader(str(root)).snapshot().processes[0].name
    assert "\x1b" not in name
    assert "\u202e" not in name
    assert len(name) <= 64


def test_snapshot_empty_comm_falls_back_to_pid(tmp_path: Path) -> None:
    root = build_proc(tmp_path / "proc", {"10": Proc(maps=line("/usr/bin/a", 1), comm="")})
    assert ProcReader(str(root)).snapshot().processes[0].name == "pid 10"


def test_snapshot_truncates_at_the_cap(tmp_path: Path) -> None:
    procs = {str(i): Proc(maps=line(f"/usr/bin/p{i}", i + 1)) for i in range(10, 20)}
    snap = ProcReader(str(build_proc(tmp_path / "proc", procs)), max_processes=4).snapshot()
    assert snap.truncated
    assert [p.pid for p in snap.processes] == [10, 11, 12, 13]


def test_snapshot_missing_proc_and_non_linux(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap = ProcReader(str(tmp_path / "nope")).snapshot()
    assert snap.processes == []
    assert snap.unreadable == 0
    root = build_proc(tmp_path / "proc", {"10": Proc(maps=line("/usr/bin/a", 1))})
    monkeypatch.setattr(host, "is_linux", lambda: False)
    assert ProcReader(str(root)).snapshot().processes == []


def test_snapshot_self_namespace_differs_from_everyone(tmp_path: Path) -> None:
    # The scanner itself runs in a container: every host process is "other".
    root = build_proc(
        tmp_path / "proc",
        {"10": Proc(maps=line("/usr/bin/a", 1)), "11": Proc(maps=line("/usr/bin/b", 2))},
        self_ns="mnt:[4026532000]",
    )
    snap = ProcReader(str(root)).snapshot()
    assert snap.processes == []
    assert snap.other_namespace == 2
