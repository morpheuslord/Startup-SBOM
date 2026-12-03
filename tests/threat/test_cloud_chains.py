"""Cloud-credential chain step (R13), terminal privilege and identity in the schema."""

from __future__ import annotations

import json

import factory as F  # noqa: N812
import pytest
from test_chains import NGINX_RCE, _nginx_pkexec

from startup_sbom.context import ScanContext
from startup_sbom.models import (
    ContainerInfo,
    IdentityHints,
    Report,
    TerminalPrivilege,
)
from startup_sbom.report import json_schema
from startup_sbom.threat import build_attack_chains, reverse_vulnerabilities
from startup_sbom.threat.facts import CloudFact, privilege_of, strongest_privilege

AWS = IdentityHints(cloud_provider="aws", instance_id="i-0123456789abcdef0")


def _chains(ctx: ScanContext, rep: Report, extra: list[object] | None = None):
    return build_attack_chains(rep, reverse_vulnerabilities(rep, ctx), ctx, extra_facts=extra)


def _cloud(chains):
    return [c for c in chains if c.goal == "cloud_credentials"]


# --------------------------------------------------------------------------- R13
def test_cloud_instance_adds_credential_chain_and_keeps_existing_ids(ctx: ScanContext) -> None:
    plain = _chains(ctx, _nginx_pkexec(nnp=False))
    rep = _nginx_pkexec(nnp=False)
    rep.identity = AWS
    cloud = _chains(ctx, rep)

    # Every chain the plain host had keeps its id: cloud chains are added, not rewritten.
    assert {c.id for c in plain} <= {c.id for c in cloud}
    extra = _cloud(cloud)
    assert extra
    chain = extra[0]
    last = chain.steps[-1]
    assert (last.rule, last.from_state, last.to_state) == ("R13", "root", "cloud_credentials")
    assert last.technique is not None
    assert last.technique.id == "T1552.005"
    assert any("i-0123456789abcdef0" in e for e in last.evidence)
    assert chain.terminal_privilege is TerminalPrivilege.ROOT
    assert "cloud credentials" in chain.narrative
    assert chain.steps[-1].id
    assert chain.steps[-1].id.startswith("step:")


def test_cloud_chain_ids_are_deterministic(ctx: ScanContext) -> None:
    def ids() -> list[str]:
        rep = _nginx_pkexec(nnp=False)
        rep.identity = AWS
        return sorted(c.id for c in _cloud(_chains(ctx, rep)))

    assert ids() == ids()


def test_container_scans_never_get_the_cloud_step(ctx: ScanContext) -> None:
    rep = _nginx_pkexec(nnp=False)
    rep.container = ContainerInfo(kind="image", image="app:1")
    rep.identity = AWS.model_copy(update={"cloud_agents": ["amazon-ssm-agent"]})
    assert not any(s.rule == "R13" for c in _chains(ctx, rep) for s in c.steps)


def test_non_cloud_datasource_alone_is_not_enough(ctx: ScanContext) -> None:
    rep = _nginx_pkexec(nnp=False)
    rep.identity = IdentityHints(cloud_provider="nocloud", instance_id="iid-local01")
    assert not _cloud(_chains(ctx, rep))


def test_credential_files_on_a_non_cloud_host_use_the_file_technique(ctx: ScanContext) -> None:
    rep = _nginx_pkexec(nnp=False)
    rep.identity = IdentityHints(
        cloud_provider="nocloud",
        instance_id="iid-local01",
        credential_files=["/root/.aws/credentials"],
    )
    chains = _cloud(_chains(ctx, rep))
    assert chains
    step = chains[0].steps[-1]
    assert step.technique is not None
    assert step.technique.id == "T1552.001"
    assert "files on disk" in step.title
    assert not any("iid-local01" in e for e in step.evidence)


def test_agent_without_cloud_init_counts(ctx: ScanContext) -> None:
    rep = _nginx_pkexec(nnp=False)
    rep.identity = IdentityHints(cloud_provider="azure", cloud_agents=["waagent"])
    step = _cloud(_chains(ctx, rep))[0].steps[-1]
    assert step.technique is not None
    assert step.technique.id == "T1552.005"
    assert any("waagent" in e for e in step.evidence)


def test_identity_without_any_cloud_sign(ctx: ScanContext) -> None:
    rep = _nginx_pkexec(nnp=False)
    rep.identity = IdentityHints(image_id="al2023-ami", image_digest="sha256:" + "0" * 64)
    assert not _cloud(_chains(ctx, rep))


def test_no_root_means_no_cloud_step(ctx: ScanContext) -> None:
    # A remote foothold as an unprivileged user with nothing that escalates.
    nginx = F.pkg("nginx", "1.24-1")
    nbin = F.binary("/usr/sbin/nginx", package=nginx.id, used_by=["systemd:nginx"])
    svc = F.service(
        "nginx",
        executables=["/usr/sbin/nginx"],
        packages=[nginx.id],
        user="www-data",
        listens=[F.tcp(443)],
    )
    v = F.vuln("CVE-RCE", nginx, cvss_scores=[F.cvss(NGINX_RCE, 9.8)], cwes=["CWE-94"])
    rep = F.make_report(packages=[nginx], services=[svc], binaries=[nbin], vulnerabilities=[v])
    rep.identity = AWS
    assert not _cloud(_chains(ctx, rep))


def test_cloud_fact_can_be_injected(ctx: ScanContext) -> None:
    fact = CloudFact(provider="gcp", instance_id="1234", agents=(), credential_files=())
    chains = _chains(ctx, _nginx_pkexec(nnp=False), extra=[fact])
    assert _cloud(chains)


# --------------------------------------------------------------------------- terminal privilege
def test_every_new_chain_has_a_terminal_privilege(ctx: ScanContext) -> None:
    rep = _nginx_pkexec(nnp=False)
    rep.identity = AWS
    chains = _chains(ctx, rep)
    assert chains
    for c in chains:
        assert c.terminal_privilege == strongest_privilege(s.to_state for s in c.steps)
        assert c.terminal_privilege is not None


@pytest.mark.parametrize(
    ("posture", "expected"),
    [
        ({"privileged": True}, TerminalPrivilege.CONTAINER_ESCAPE),
        ({"pid_mode": "host"}, TerminalPrivilege.HOST),
    ],
)
def test_container_chains_report_escape_privileges(
    ctx: ScanContext, posture: dict[str, object], expected: TerminalPrivilege
) -> None:
    from startup_sbom.models import Activation, InitSystem

    app = F.pkg("app", "1.0")
    abin = F.binary("/app/server", package=app.id, used_by=["container:entrypoint"])
    svc = F.service(
        "entrypoint",
        executables=["/app/server"],
        packages=[app.id],
        init=InitSystem.CONTAINER,
        activation=[Activation.ENTRYPOINT],
    )
    v = F.vuln("CVE-APP", app, cvss_scores=[F.cvss(NGINX_RCE, 9.8)], cwes=["CWE-94"])
    container = ContainerInfo.model_validate(
        {"kind": "container", "exposed_ports": ["8080/tcp"], **posture}
    )
    rep = F.make_report(
        packages=[app], services=[svc], binaries=[abin], vulnerabilities=[v], container=container
    )
    chains = _chains(ctx, rep)
    assert any(c.terminal_privilege is expected for c in chains)


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        ([], None),
        (["persistence", "cloud_credentials", "remote"], None),
        (["local:www-data"], TerminalPrivilege.USER),
        (["local:www-data", "root", "persistence"], TerminalPrivilege.ROOT),
        (["host", "root", "container_escape"], TerminalPrivilege.HOST),
        (["root", "container_escape"], TerminalPrivilege.CONTAINER_ESCAPE),
        (["", "local:", "ROOT", "root\x00", "💥"], TerminalPrivilege.USER),
    ],
)
def test_strongest_privilege(states: list[str], expected: TerminalPrivilege | None) -> None:
    assert strongest_privilege(states) is expected
    assert strongest_privilege(iter(states)) is expected


def test_privilege_of_outcomes_is_none() -> None:
    assert privilege_of("persistence") is None
    assert privilege_of("cloud_credentials") is None
    assert privilege_of("local:svc") is TerminalPrivilege.USER


# --------------------------------------------------------------------------- schema
def test_schema_publishes_identity_and_terminal_privilege() -> None:
    schema = json.loads(json_schema())
    defs = schema["$defs"]
    assert "identity" in schema["properties"]
    assert "terminal_privilege" in defs["AttackChain"]["properties"]
    assert defs["TerminalPrivilege"]["enum"] == ["user", "root", "container_escape", "host"]
    props = defs["IdentityHints"]["properties"]
    for name in ("cloud_provider", "instance_id", "image_digest", "credential_files"):
        assert name in props
    # Additive: neither field is required.
    assert "identity" not in schema.get("required", [])
    assert "terminal_privilege" not in defs["AttackChain"].get("required", [])
