"""Identity hints: which cloud instance, image or container a scanned root belongs to.

Orchestrators such as cloudg join a report to their own inventory through these
hints (see ``Docs/design/cloudg-exchange.md``).  Everything is read from the
target through :class:`~startup_sbom.rootfs.RootFS`, so it stays root-confined:

* cloud-init state under ``/var/lib/cloud`` (instance id, datasource) and, on a
  live node, the non-sensitive ``/run/cloud-init/instance-data.json``;
* image ids the build recorded: Amazon Linux ``/etc/image-id``, ``IMAGE_ID`` in
  os-release, Ubuntu cloud images' ``/etc/cloud/build.info``;
* the image digest and reference for container and image targets;
* cloud agents and credential files, by presence only.  Credential files are
  never opened.

Values from the image are untrusted: anything that does not look like an
identifier is dropped rather than cleaned up.
"""

from __future__ import annotations

import json
import posixpath
import re
from typing import Any

from startup_sbom.distro import OS_RELEASE_PATHS, parse_os_release
from startup_sbom.errors import RootFSError
from startup_sbom.models import ContainerInfo, IdentityHints, TargetInfo
from startup_sbom.rootfs import RootFS

CLOUD_DIR = "/var/lib/cloud"
INSTANCE_DATA = "/run/cloud-init/instance-data.json"
_TEXT_LIMIT = 64 * 1024
_JSON_LIMIT = 1024 * 1024
_MAX_HOMES = 1000
_IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+=-]{0,255}$")
_DATASOURCE = re.compile(r"DataSource([A-Za-z0-9]+)")
_EC2_INSTANCE = re.compile(r"^i-[0-9a-f]{8,17}$")

#: cloud-init datasource (lower case, ``Local``/``Net`` suffix removed) or
#: ``cloud_name`` → provider name used in the report.
PROVIDERS: dict[str, str] = {
    "ec2": "aws",
    "aws": "aws",
    "gce": "gcp",
    "azure": "azure",
    "oracle": "oracle",
    "aliyun": "alibaba",
    "ibmcloud": "ibm",
    "openstack": "openstack",
    "digitalocean": "digitalocean",
    "hetzner": "hetzner",
    "scaleway": "scaleway",
    "exoscale": "exoscale",
    "cloudstack": "cloudstack",
    "vultr": "vultr",
    "upcloud": "upcloud",
    "akamai": "akamai",
    "nocloud": "nocloud",
    "none": "none",
    "configdrive": "configdrive",
    "lxd": "lxd",
    "maas": "maas",
    "ovf": "ovf",
    "vmware": "vmware",
    "wsl": "wsl",
}

#: Datasources that are not a cloud with an instance credential service.
NON_CLOUD_PROVIDERS = frozenset(
    {"none", "nocloud", "configdrive", "lxd", "maas", "ovf", "vmware", "wsl"}
)

#: Cloud agent → (in-image paths that show it is installed, provider it implies).
CLOUD_AGENTS: dict[str, tuple[tuple[str, ...], str]] = {
    "amazon-ssm-agent": (
        ("/usr/bin/amazon-ssm-agent", "/usr/sbin/amazon-ssm-agent", "/snap/amazon-ssm-agent"),
        "aws",
    ),
    "google-guest-agent": (("/usr/bin/google_guest_agent",), "gcp"),
    "google-osconfig-agent": (("/usr/bin/google_osconfig_agent",), "gcp"),
    "waagent": (("/usr/sbin/waagent", "/usr/bin/waagent"), "azure"),
    "azcmagent": (("/opt/azcmagent/bin/azcmagent",), "azure"),
    "oracle-cloud-agent": (("/usr/bin/oracle-cloud-agent",), "oracle"),
    "aliyun-service": (("/usr/sbin/aliyun-service",), "alibaba"),
}

#: Files under a home directory that hold cloud credentials (presence only).
HOME_CREDENTIAL_FILES = (
    ".aws/credentials",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".azure/msal_token_cache.json",
    ".azure/accessTokens.json",
    ".oci/config",
)
SYSTEM_CREDENTIAL_FILES = ("/etc/boto.cfg",)


class IdentityReader:
    """Collects :class:`IdentityHints` for one target; ``read()`` is the entry point."""

    def __init__(
        self, fs: RootFS, target: TargetInfo, container: ContainerInfo | None = None
    ) -> None:
        self.fs = fs
        self.target = target
        self.container = container
        self.hints = IdentityHints()

    def read(self) -> IdentityHints | None:
        """All hints found, or ``None`` when the target gave none."""
        self._cloud_init()
        self._instance_data()
        self._image_ids()
        self._image_digest()
        self._agents()
        self._credential_files()
        h = self.hints
        if h.cloud_provider is None and h.instance_id and _EC2_INSTANCE.match(h.instance_id):
            h.cloud_provider = "aws"
        h.evidence = sorted(set(h.evidence))
        return h if h.model_dump(exclude_defaults=True) else None

    # -- cloud-init -----------------------------------------------------------
    def _cloud_init(self) -> None:
        """Instance id and datasource from cloud-init's on-disk state."""
        path = f"{CLOUD_DIR}/data/instance-id"
        text = self._text(path)
        iid = _ident(text.splitlines()[0]) if text and text.strip() else None
        if iid is None:
            # /var/lib/cloud/instance -> /var/lib/cloud/instances/<instance-id>
            path = f"{CLOUD_DIR}/instance"
            try:
                iid = _ident(posixpath.basename(self.fs.readlink(path).rstrip("/")))
            except (RootFSError, OSError):
                iid = None
        if iid is not None:
            self._set("instance_id", iid, path)

        for path in (f"{CLOUD_DIR}/instance/datasource", f"{CLOUD_DIR}/data/result.json"):
            text = self._text(path)
            m = _DATASOURCE.search(text or "")
            if m:
                self._set("cloud_provider", _provider(m.group(1)), path)
                return

    def _instance_data(self) -> None:
        """Region, zone, account and image from cloud-init's non-sensitive instance data.

        The file lives on ``/run`` so it only exists on a live node (``host:`` or a
        DaemonSet scanning ``dir:/host``); disk snapshots do not have it.
        """
        doc = self._json(INSTANCE_DATA)
        if doc is None:
            return
        v1 = _obj(doc.get("v1"))
        cloud = _ident(v1.get("cloud_name"))
        if cloud is not None:
            self._set("cloud_provider", _provider(cloud), INSTANCE_DATA)
        for field, key in (
            ("instance_id", "instance_id"),
            ("region", "region"),
            ("availability_zone", "availability_zone"),
        ):
            value = _ident(v1.get(key))
            if value is not None:
                self._set(field, value, INSTANCE_DATA)
        ds = _obj(doc.get("ds"))
        meta = _obj(ds.get("meta_data"))
        ami = _ident(meta.get("ami-id") or meta.get("ami_id"))
        if ami is not None:
            self._set("cloud_image_id", ami, INSTANCE_DATA)
        identity = _obj(_obj(_obj(ds.get("dynamic")).get("instance-identity")).get("document"))
        account = _ident(identity.get("accountId"))
        if account is not None:
            self._set("account_id", account, INSTANCE_DATA)

    # -- images -----------------------------------------------------------------
    def _image_ids(self) -> None:
        """Image name and version recorded by the image build (first source wins)."""
        text = self._text("/etc/image-id")
        if text is not None:
            rel = parse_os_release(text)
            self._image("/etc/image-id", rel.get("IMAGE_NAME"), rel.get("IMAGE_VERSION"))
        for path in OS_RELEASE_PATHS:
            text = self._text(path)
            if text is not None:
                rel = parse_os_release(text)
                self._image(path, rel.get("IMAGE_ID"), rel.get("IMAGE_VERSION"))
                break
        text = self._text("/etc/cloud/build.info")
        if text is not None:
            info = {
                k.strip().lower(): v.strip()
                for k, sep, v in (line.partition(":") for line in text.splitlines())
                if sep
            }
            self._image("/etc/cloud/build.info", info.get("build_name"), info.get("serial"))

    def _image(self, path: str, image_id: str | None, version: str | None) -> None:
        image_id, version = _ident(image_id), _ident(version)
        if self.hints.image_id is not None or image_id is None:
            return
        self._set("image_id", image_id, path)
        if version is not None:
            self._set("image_version", version, path)

    def _image_digest(self) -> None:
        """Digest and reference of container and image targets (from acquisition)."""
        c = self.container
        digest = (c.image_digest if c else None) or self.target.digest
        if digest:
            self.hints.image_digest = _ident(digest)
        if c is not None:
            self.hints.image_reference = _ident(c.image or self.target.reference)

    # -- agents and credentials -------------------------------------------------
    def _agents(self) -> None:
        """Cloud agents installed in the image; each also implies a provider."""
        found: list[str] = []
        for name, (paths, provider) in CLOUD_AGENTS.items():
            hit = next((p for p in paths if self.fs.exists(p)), None)
            if hit is None:
                continue
            found.append(name)
            self.hints.evidence.append(hit)
            if self.hints.cloud_provider is None:
                self.hints.cloud_provider = provider
        self.hints.cloud_agents = sorted(found)

    def _credential_files(self) -> None:
        """Cloud credential files root can read (checked for presence, never opened)."""
        homes = ["/root"] + [
            posixpath.join("/home", n) for n in self.fs.safe_listdir("/home")[:_MAX_HOMES]
        ]
        candidates = [posixpath.join(h, rel) for h in homes for rel in HOME_CREDENTIAL_FILES]
        candidates.extend(SYSTEM_CREDENTIAL_FILES)
        self.hints.credential_files = sorted(p for p in candidates if self.fs.is_file(p))

    # -- helpers ----------------------------------------------------------------
    def _set(self, field: str, value: str | None, path: str) -> None:
        """Set a hint once (first source wins) and record where it came from."""
        if value is None or getattr(self.hints, field) is not None:
            return
        setattr(self.hints, field, value)
        self.hints.evidence.append(self.fs.try_resolve(path) or path)

    def _text(self, path: str) -> str | None:
        return self.fs.try_read_text(path, _TEXT_LIMIT)

    def _json(self, path: str) -> dict[str, Any] | None:
        text = self.fs.try_read_text(path, _JSON_LIMIT)
        if text is None:
            return None
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            self.fs.warnings.append(f"could not parse {path} as JSON")
            return None
        return doc if isinstance(doc, dict) else None


def _ident(value: object) -> str | None:
    """``value`` when it looks like an identifier, else ``None``."""
    if not isinstance(value, str):
        return None
    value = value.strip().strip("\"'")
    return value if _IDENT.match(value) else None


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _provider(name: str) -> str:
    """Provider for a datasource or cloud name (``Ec2Local`` → ``aws``)."""
    key = name.lower()
    for suffix in ("local", "net"):
        if key.endswith(suffix) and key[: -len(suffix)] in PROVIDERS:
            key = key[: -len(suffix)]
    return PROVIDERS.get(key, re.sub(r"[^a-z0-9]", "", key)[:32] or "unknown")
