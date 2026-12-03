"""Identity hints read from a root filesystem (cloud-init, image ids, agents, digests)."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from fsbuilder import Dir, File, Spec, Symlink
from startup_sbom.context import ScanOptions
from startup_sbom.identity import CLOUD_AGENTS, IdentityReader
from startup_sbom.models import ContainerInfo, IdentityHints, Report, TargetInfo
from startup_sbom.pipeline import scan
from startup_sbom.rootfs import RootFS

needs_symlinks = pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges")

DIR_TARGET = TargetInfo(kind="dir", reference="/mnt/disk")
IID = "i-0123456789abcdef0"

MakeFS = Callable[[Spec], RootFS]


def _read(fs: RootFS, target: TargetInfo = DIR_TARGET, container: ContainerInfo | None = None):
    return IdentityReader(fs, target, container).read()


def _instance_data(**v1: object) -> str:
    return json.dumps(
        {
            "v1": v1,
            "ds": {
                "meta_data": {"ami-id": "ami-0fedcba9876543210"},
                "dynamic": {"instance-identity": {"document": {"accountId": "123456789012"}}},
            },
        }
    )


# --------------------------------------------------------------------------- good paths
def test_ec2_instance_from_cloud_init_state(make_fs: MakeFS) -> None:
    hints = _read(
        make_fs(
            {
                "/var/lib/cloud/data/instance-id": f"{IID}\n",
                "/var/lib/cloud/instances/" + IID + "/datasource": (
                    "DataSourceEc2Local: DataSourceEc2Local\n"
                ),
                "/var/lib/cloud/instance": Symlink(f"/var/lib/cloud/instances/{IID}"),
                "/etc/image-id": (
                    'image_name="al2023-ami-2023.6.20241010.0-kernel-6.1-x86_64"\n'
                    'image_version="2023"\nimage_arch="x86_64"\n'
                ),
                "/usr/bin/amazon-ssm-agent": File(b"", mode=0o755),
            }
        )
    )
    assert hints is not None
    assert hints.cloud_provider == "aws"
    assert hints.instance_id == IID
    assert hints.image_id == "al2023-ami-2023.6.20241010.0-kernel-6.1-x86_64"
    assert hints.image_version == "2023"
    assert hints.cloud_agents == ["amazon-ssm-agent"]
    assert "/var/lib/cloud/data/instance-id" in hints.evidence
    # The datasource path is recorded canonically (through the instance symlink).
    assert f"/var/lib/cloud/instances/{IID}/datasource" in hints.evidence
    assert "/etc/image-id" in hints.evidence
    assert hints.evidence == sorted(set(hints.evidence))


@needs_symlinks
def test_instance_id_from_instance_symlink_when_data_file_missing(make_fs: MakeFS) -> None:
    hints = _read(
        make_fs(
            {
                f"/var/lib/cloud/instances/{IID}": Dir(),
                "/var/lib/cloud/instance": Symlink(f"/var/lib/cloud/instances/{IID}/"),
            }
        )
    )
    assert hints is not None
    assert hints.instance_id == IID
    # An EC2-shaped id with no datasource still says AWS.
    assert hints.cloud_provider == "aws"


def test_live_instance_data_adds_region_zone_account_and_ami(make_fs: MakeFS) -> None:
    hints = _read(
        make_fs(
            {
                "/run/cloud-init/instance-data.json": _instance_data(
                    cloud_name="aws",
                    instance_id=IID,
                    region="eu-west-1",
                    availability_zone="eu-west-1b",
                )
            }
        )
    )
    assert hints is not None
    assert (hints.cloud_provider, hints.instance_id) == ("aws", IID)
    assert (hints.region, hints.availability_zone) == ("eu-west-1", "eu-west-1b")
    assert hints.cloud_image_id == "ami-0fedcba9876543210"
    assert hints.account_id == "123456789012"
    assert hints.evidence == ["/run/cloud-init/instance-data.json"]


def test_on_disk_state_wins_over_instance_data(make_fs: MakeFS) -> None:
    hints = _read(
        make_fs(
            {
                "/var/lib/cloud/data/instance-id": "disk-id\n",
                "/var/lib/cloud/data/result.json": '{"v1": {"datasource": "DataSourceGCE"}}',
                "/run/cloud-init/instance-data.json": _instance_data(
                    cloud_name="aws", instance_id="run-id"
                ),
            }
        )
    )
    assert hints is not None
    assert (hints.cloud_provider, hints.instance_id) == ("gcp", "disk-id")


@pytest.mark.parametrize(
    ("datasource", "provider"),
    [
        ("DataSourceEc2", "aws"),
        ("DataSourceAzure", "azure"),
        ("DataSourceGCELocal", "gcp"),
        ("DataSourceOracle", "oracle"),
        ("DataSourceAliYun", "alibaba"),
        ("DataSourceIBMCloud", "ibm"),
        ("DataSourceNoCloudNet", "nocloud"),
        ("DataSourceNone", "none"),
        ("DataSourceFooBar9", "foobar9"),
    ],
)
def test_datasource_maps_to_provider(make_fs: MakeFS, datasource: str, provider: str) -> None:
    hints = _read(
        make_fs({"/var/lib/cloud/instance/datasource": f"{datasource}: {datasource} [seed=x]\n"})
    )
    assert hints is not None
    assert hints.cloud_provider == provider


@pytest.mark.parametrize("agent", sorted(CLOUD_AGENTS))
def test_each_cloud_agent_is_found_and_implies_its_provider(make_fs: MakeFS, agent: str) -> None:
    paths, provider = CLOUD_AGENTS[agent]
    hints = _read(make_fs({paths[0]: File(b"", mode=0o755)}))
    assert hints is not None
    assert hints.cloud_agents == [agent]
    assert hints.cloud_provider == provider
    assert hints.evidence == [paths[0]]


def test_snap_installed_ssm_agent(make_fs: MakeFS) -> None:
    hints = _read(make_fs({"/snap/amazon-ssm-agent/current": Dir()}))
    assert hints is not None
    assert hints.cloud_agents == ["amazon-ssm-agent"]


def test_os_release_image_id_and_ubuntu_build_info(make_fs: MakeFS) -> None:
    hints = _read(
        make_fs({"/etc/os-release": 'ID=flatcar\nIMAGE_ID="kiosk"\nIMAGE_VERSION="4.2"\n'})
    )
    assert hints is not None
    assert (hints.image_id, hints.image_version) == ("kiosk", "4.2")

    hints = _read(make_fs({"/etc/cloud/build.info": "build_name: server\nserial: 20241004\n"}))
    assert hints is not None
    assert (hints.image_id, hints.image_version) == ("server", "20241004")


def test_image_id_file_wins_and_versions_are_not_mixed(make_fs: MakeFS) -> None:
    hints = _read(
        make_fs(
            {
                "/etc/image-id": 'image_name="al2-ami"\n',
                "/etc/os-release": 'ID=amzn\nIMAGE_ID="other"\nIMAGE_VERSION="9"\n',
            }
        )
    )
    assert hints is not None
    assert hints.image_id == "al2-ami"
    # The version of a source that lost must not be attached to the winner.
    assert hints.image_version is None


def test_container_digest_and_reference() -> None:
    container = ContainerInfo(
        kind="image", image="registry.example/app:1.2", image_digest="sha256:" + "a" * 64
    )
    target = TargetInfo(kind="oci-archive", reference="/in/app.tar", digest="sha256:" + "b" * 64)

    class _Empty(RootFS):
        def _lstat_raw(self, cpath: str) -> None:
            return None

        def _listdir_raw(self, cpath: str) -> list[str]:
            return []

    hints = IdentityReader(_Empty(), target, container).read()
    assert hints is not None
    assert hints.image_digest == "sha256:" + "a" * 64
    assert hints.image_reference == "registry.example/app:1.2"

    # No container record: the target digest is used and there is no reference.
    hints = IdentityReader(_Empty(), target).read()
    assert hints is not None
    assert (hints.image_digest, hints.image_reference) == ("sha256:" + "b" * 64, None)


def test_credential_files_are_listed_but_never_opened(make_fs: MakeFS) -> None:
    fs = make_fs(
        {
            "/root/.aws/credentials": File("[default]\naws_secret_access_key=SECRET\n", mode=0o600),
            "/home/alice/.config/gcloud/application_default_credentials.json": "{}",
            "/home/bob/.azure/accessTokens.json": "[]",
            "/home/carol/.aws": Dir(),  # directory but no credentials file
            "/etc/boto.cfg": "[Credentials]\n",
        }
    )
    opened: list[str] = []
    real_open = fs.open

    def spy(path: str):  # type: ignore[no-untyped-def]
        opened.append(path)
        return real_open(path)

    fs.open = spy  # type: ignore[method-assign]
    hints = _read(fs)
    assert hints is not None
    assert hints.credential_files == [
        "/etc/boto.cfg",
        "/home/alice/.config/gcloud/application_default_credentials.json",
        "/home/bob/.azure/accessTokens.json",
        "/root/.aws/credentials",
    ]
    assert not set(opened) & set(hints.credential_files)
    assert "SECRET" not in hints.model_dump_json()


# --------------------------------------------------------------------------- nothing to say
def test_plain_rootfs_has_no_identity(make_fs: MakeFS) -> None:
    assert _read(make_fs({"/etc/os-release": "ID=debian\nVERSION_ID=12\n"})) is None


def test_cloud_init_installed_but_never_run_is_not_an_identity(make_fs: MakeFS) -> None:
    fs = make_fs({"/etc/cloud/cloud.cfg": "datasource_list: [Ec2]\n", "/var/lib/cloud": Dir()})
    assert _read(fs) is None


# --------------------------------------------------------------------------- bad and ugly input
@pytest.mark.parametrize(
    "content",
    [
        "",
        "\n\n",
        "i-123 with spaces\n",
        "-starts-with-dash\n",
        "\x1b]0;pwned\x07\n",
        "x" * 300 + "\n",
        "../../etc/passwd\n",
    ],
)
def test_junk_instance_id_is_dropped(make_fs: MakeFS, content: str) -> None:
    hints = _read(make_fs({"/var/lib/cloud/data/instance-id": content}))
    assert hints is None


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[1, 2, 3]",
        '"just a string"',
        '{"v1": "not an object", "ds": []}',
        '{"v1": {"cloud_name": 7, "instance_id": ["i-1"], "region": null}}',
        '{"ds": {"dynamic": {"instance-identity": {"document": "nope"}}}}',
        "[" * 100_000 + "]" * 100_000,
    ],
    ids=lambda v: repr(v)[:40],  # huge inputs: keep test ids under the OS env-var limit
)
def test_malformed_instance_data_is_ignored(make_fs: MakeFS, content: str) -> None:
    assert _read(make_fs({"/run/cloud-init/instance-data.json": content})) is None


def test_oversized_files_are_skipped_with_a_warning(make_fs: MakeFS) -> None:
    fs = make_fs(
        {
            "/var/lib/cloud/data/instance-id": "i-0" + "a" * (70 * 1024),
            "/run/cloud-init/instance-data.json": " " * (2 * 1024 * 1024),
        }
    )
    assert _read(fs) is None
    assert any("instance-id" in w for w in fs.warnings)


def test_datasource_text_without_a_datasource_name(make_fs: MakeFS) -> None:
    fs = make_fs({"/var/lib/cloud/instance/datasource": "garbage\x00\xff\n"})
    assert _read(fs) is None


@needs_symlinks
def test_symlink_tricks_stay_inside_the_root(make_fs: MakeFS) -> None:
    fs = make_fs(
        {
            # Absolute symlink resolves inside the scanned root, never the scanner's host.
            "/var/lib/cloud/data/instance-id": Symlink("/../../../../etc/hostname"),
            "/etc/hostname": "inside-root\n",
            # A self-loop must not hang or crash.
            "/var/lib/cloud/instance": Symlink("/var/lib/cloud/instance"),
            "/etc/image-id": Symlink("/etc/image-id"),
        }
    )
    hints = _read(fs)
    assert hints is not None
    assert hints.instance_id == "inside-root"
    assert hints.evidence == ["/etc/hostname"]


def test_wrong_file_types_are_ignored(make_fs: MakeFS) -> None:
    fs = make_fs(
        {
            "/var/lib/cloud/data/instance-id": Dir(),
            "/var/lib/cloud/instance": Dir(),  # a directory, not the usual symlink
            "/run/cloud-init/instance-data.json": Dir(),
            "/home": "a file where /home should be\n",
            "/root/.aws/credentials": Dir(),
        }
    )
    assert _read(fs) is None


def test_many_home_directories_are_bounded(make_dir_fs: Callable[[Spec], RootFS]) -> None:
    spec: Spec = {f"/home/u{i:05d}": Dir() for i in range(1200)}
    spec["/home/u00001/.aws/credentials"] = "x"
    spec["/home/u01199/.aws/credentials"] = "x"  # beyond the cap
    hints = _read(make_dir_fs(spec))
    assert hints is not None
    assert hints.credential_files == ["/home/u00001/.aws/credentials"]


# --------------------------------------------------------------------------- report wiring
def test_scan_records_identity_in_the_report(tmp_path: Path) -> None:
    from fsbuilder import build_dir

    root = build_dir(
        tmp_path / "root",
        {
            "/etc/os-release": "ID=amzn\nVERSION_ID=2023\n",
            "/var/lib/cloud/data/instance-id": f"{IID}\n",
            "/var/lib/cloud/data/result.json": '{"v1": {"datasource": "DataSourceEc2Local"}}',
        },
    )
    report = scan(
        f"dir:{root}",
        ScanOptions(offline=True, vuln_sources=(), eol=False, language_packages=False),
    )
    assert report.identity is not None
    assert (report.identity.cloud_provider, report.identity.instance_id) == ("aws", IID)
    assert report.metadata.schema_version == "2.3"
    # Round-trips through the native JSON.
    again = Report.model_validate_json(report.model_dump_json())
    assert again.identity == report.identity


def test_pre_2_3_reports_still_load() -> None:
    old = {
        "metadata": {
            "tool_version": "2.0.6",
            "schema_version": "2.2",
            "scan_id": "x",
            "started": "2026-01-01T00:00:00Z",
            "target": {"kind": "dir", "reference": "/"},
        },
        "attack_chains": [
            {
                "id": "chain-1",
                "entry": "remote",
                "goal": "root",
                "steps": [],
                "likelihood": 0.5,
                "impact": 0.9,
                "score": 45.0,
                "ssvc_decision": "Attend",
                "narrative": "n",
            }
        ],
    }
    report = Report.model_validate(old)
    assert report.identity is None
    assert report.attack_chains[0].terminal_privilege is None


def test_identity_rejects_unknown_fields() -> None:
    with pytest.raises(ValueError, match="extra"):
        IdentityHints.model_validate({"instance_id": "i-1", "secret": "x"})
