"""Reviewable fix artifacts (``-f fixes``) built from the minimal fix plan.

The output is a directory of files for a human to read, test and apply:

* ``systemd/<unit>.d/50-startup-sbom-hardening.conf``: drop-ins holding only the
  directives that break a chain edge, each commented with the chains it breaks
  and what it may break;
* ``ansible/startup-sbom-fixes.yml``: the same drop-ins and the plan's package
  upgrades as Ansible tasks (hosts and ``dir:`` targets);
* ``docker/Dockerfile.suggestions``: base bump, targeted upgrades, the drop-ins,
  ``chmod u-s`` and a non-root ``USER`` (images and containers);
* ``README.md``: the plan, and what each file does.

Nothing is applied: no command is run and nothing outside the output directory is
touched.  Every value from the scanned system is validated before it reaches a
shell line, a unit file or YAML, and comments are single-line sanitised text.
"""

from __future__ import annotations

import json
import re
import shlex
from collections import defaultdict
from dataclasses import dataclass, field

from startup_sbom import __version__
from startup_sbom.errors import OutputError
from startup_sbom.initsys.systemd.hardening import capability_set, from_settings
from startup_sbom.initsys.systemd.loader import Settings
from startup_sbom.initsys.systemd.parser import parse_unit_name, parse_unit_text
from startup_sbom.models import (
    AttackChain,
    AttackStep,
    Binary,
    Fix,
    InitSystem,
    Package,
    PackageType,
    Report,
    Service,
    WhatIf,
)
from startup_sbom.report.markdown import md, table
from startup_sbom.report.native import RenderOptions
from startup_sbom.textsafe import safe

DROPIN = "50-startup-sbom-hardening.conf"
PLAYBOOK = "ansible/startup-sbom-fixes.yml"
DOCKERFILE = "docker/Dockerfile.suggestions"
README = "README.md"
#: What each directive this module may write can break, for the comment above it.
MAY_BREAK = {
    "NoNewPrivileges": (
        "the service and its children can no longer gain privileges through setuid/setgid "
        "programs or file capabilities (sudo, su, newgrp, some mail and backup helpers); "
        "test every code path that runs such a helper"
    ),
    "CapabilityBoundingSet": (
        "anything in the service that really needs the removed capabilities (mounting, "
        "changing network settings, switching users, raw devices) will fail; check the "
        "service's documentation and test before rollout"
    ),
}
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:@/-]{0,127}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}$")
_PATH = re.compile(r"^/[A-Za-z0-9._+@/-]{1,255}$")
_DIRECTIVE = re.compile(r"^(?P<key>[A-Za-z]+)=(?P<value>[A-Za-z0-9_~ ]{1,512})$")
_MAX_CHAINS = 10


def _comment(text: object, limit: int = 300) -> str:
    """A single comment line: control characters and newlines can never escape it."""
    return "# " + safe(text, limit)


def _shell_ok(value: str, pattern: re.Pattern[str]) -> bool:
    return bool(pattern.match(value)) and ".." not in value.split("/")


# --------------------------------------------------------------------------- the plan
class FixPlan:
    """The report's minimal fix plan, resolved to fixes and the chains they break."""

    def __init__(self, report: Report) -> None:
        self.report = report
        expl = report.explanations
        self.plan: WhatIf | None = expl.fix_plan[0] if expl and expl.fix_plan else None
        by_id = {f.id: f for f in (expl.fixes if expl else [])}
        ids = self.plan.fixes if self.plan else []
        self.fixes: list[Fix] = [by_id[i] for i in ids if i in by_id]
        self.chains_of: dict[str, list[AttackChain]] = defaultdict(list)
        self.steps: dict[str, AttackStep] = {}
        for c in report.attack_chains:
            for s in c.steps:
                if s.id:
                    self.chains_of[s.id].append(c)
                    self.steps.setdefault(s.id, s)
        self.services = report.service_by_id()
        self.packages = report.package_by_id()

    def chains(self, fix: Fix) -> list[AttackChain]:
        """Chains ``fix`` breaks, strongest first."""
        seen = {c.id: c for k in fix.breaks for c in self.chains_of.get(k, [])}
        return sorted(seen.values(), key=lambda c: (-c.score, c.id))

    def breaks_lines(self, fix: Fix) -> list[str]:
        """``Breaks chain <id> (entry -> goal) at <step>`` lines, bounded."""
        lines: list[str] = []
        for c in self.chains(fix):
            at = [s for s in c.steps if s.id in fix.breaks]
            step = at[0] if at else None
            where = f" at {step.rule} {step.from_state} -> {step.to_state}" if step else ""
            lines.append(f"Breaks chain {c.id} ({c.entry} -> {c.goal}){where}")
        if len(lines) > _MAX_CHAINS:
            lines = [*lines[:_MAX_CHAINS], f"... and {len(lines) - _MAX_CHAINS} more chain(s)"]
        return lines

    def chain_ids(self, fix: Fix) -> str:
        ids = [c.id for c in self.chains(fix)]
        more = f" +{len(ids) - 3}" if len(ids) > 3 else ""
        return ", ".join(ids[:3]) + more if ids else "no chain"


# --------------------------------------------------------------------------- systemd
@dataclass(slots=True)
class DropIn:
    """One unit's hardening drop-in: directives, each with the fix that asks for it."""

    unit: str
    directives: list[tuple[str, Fix]] = field(default_factory=list)

    @property
    def path(self) -> str:
        return f"systemd/{self.unit}.d/{DROPIN}"

    @property
    def install_path(self) -> str:
        return f"/etc/systemd/system/{self.unit}.d/{DROPIN}"

    def render(self, plan: FixPlan, header: str) -> str:
        out = [
            _comment(f"Startup-SBOM hardening for {self.unit}. {header}"),
            "# Review and test before use: nothing has been applied. Install as",
            _comment(f"  {self.install_path}"),
            _comment(f"then run: systemctl daemon-reload && systemctl restart {self.unit}"),
            "[Service]",
        ]
        for directive, fix in self.directives:
            key = directive.partition("=")[0]
            out += ["", _comment(f"Fix {fix.id}: {fix.action}")]
            out += [_comment(line) for line in plan.breaks_lines(fix)]
            out += [_comment(f"May break: {MAY_BREAK[key]}.", 400), directive]
        text = "\n".join(out) + "\n"
        self.validate(text)
        return text

    def validate(self, text: str) -> None:
        """Parse ``text`` with the repo's own systemd parser and check every directive took."""
        expected = [("Service", *d.partition("=")[::2]) for d, _ in self.directives]
        entries = parse_unit_text(text)
        if entries != expected:
            raise OutputError(f"generated drop-in for {self.unit} does not parse as written")
        sec = from_settings(Settings(entries).section("Service"))
        for directive, _ in self.directives:
            key, _, value = directive.partition("=")
            if key == "NoNewPrivileges" and not sec.no_new_privileges:
                raise OutputError(f"drop-in for {self.unit}: NoNewPrivileges did not take")
            if key == "CapabilityBoundingSet":
                removed = frozenset(capability_set([value.removeprefix("~")]))
                if not sec.capability_bounding_set.isdisjoint(removed):
                    raise OutputError(f"drop-in for {self.unit}: capabilities were not removed")


# --------------------------------------------------------------------------- packages
@dataclass(frozen=True, slots=True)
class Upgrade:
    """A plan upgrade whose name and version are safe to put on a command line."""

    fix: Fix
    package: Package

    @property
    def spec(self) -> str:
        """``name>=version`` for language ecosystems."""
        return f"{self.package.name}>={self.fix.version}"


class PackageCommands:
    """How each package manager upgrades a list of packages, in a Dockerfile and Ansible."""

    OS_TYPES = (PackageType.DEB, PackageType.RPM, PackageType.APK, PackageType.ALPM)
    SUPPORTED = (*OS_TYPES, PackageType.PYPI, PackageType.NPM)

    @staticmethod
    def run_line(ptype: PackageType, ups: list[Upgrade]) -> str | None:
        names = " ".join(shlex.quote(u.package.name) for u in ups)
        if ptype is PackageType.DEB:
            return (
                "RUN apt-get update \\\n"
                f" && apt-get install -y --only-upgrade {names} \\\n"
                " && rm -rf /var/lib/apt/lists/*"
            )
        if ptype is PackageType.RPM:
            return f"RUN dnf -y upgrade {names} && dnf clean all"
        if ptype is PackageType.APK:
            return f"RUN apk upgrade --no-cache {names}"
        if ptype is PackageType.ALPM:
            return "RUN pacman -Syu --noconfirm  # Arch does not support partial upgrades"
        if ptype is PackageType.PYPI:
            specs = " ".join(shlex.quote(u.spec) for u in ups)
            return f"RUN pip install --no-cache-dir {specs}"
        if ptype is PackageType.NPM:
            specs = " ".join(shlex.quote(f"{u.package.name}@>={u.fix.version}") for u in ups)
            return f"RUN npm install -g {specs}"
        return None

    @staticmethod
    def ansible_task(ptype: PackageType, ups: list[Upgrade]) -> dict[str, object] | None:
        names = [u.package.name for u in ups]
        module: dict[str, object]
        if ptype is PackageType.DEB:
            module = {
                "ansible.builtin.apt": {
                    "name": names,
                    "state": "latest",
                    "only_upgrade": True,
                    "update_cache": True,
                }
            }
        elif ptype is PackageType.RPM:
            module = {
                "ansible.builtin.dnf": {"name": names, "state": "latest", "update_only": True}
            }
        elif ptype is PackageType.APK:
            module = {
                "community.general.apk": {"name": names, "state": "latest", "update_cache": True}
            }
        elif ptype is PackageType.ALPM:
            module = {"community.general.pacman": {"update_cache": True, "upgrade": True}}
        elif ptype is PackageType.PYPI:
            module = {"ansible.builtin.pip": {"name": [u.spec for u in ups]}}
        elif ptype is PackageType.NPM:
            npm = {"name": "{{ item }}", "global": True, "state": "latest"}
            module = {"community.general.npm": npm, "loop": names}
        else:
            return None
        versions = ", ".join(f"{u.package.name} >= {u.fix.version}" for u in ups)
        return {"name": f"Upgrade {versions}", **module, "tags": ["startup-sbom-plan"]}


# --------------------------------------------------------------------------- YAML
class Yaml:
    """Block-style YAML for the few shapes a playbook needs.

    Strings are double-quoted with every non-ASCII or control character escaped,
    so nothing from the scanned system can start a new key, list item or comment.
    """

    _KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")

    @classmethod
    def dump(cls, value: object, indent: int = 0) -> list[str]:
        pad = " " * indent
        if isinstance(value, dict):
            out: list[str] = []
            for k, v in value.items():
                key = k if cls._KEY.match(k) else json.dumps(k)
                if isinstance(v, dict | list) and v:
                    out += [f"{pad}{key}:", *cls.dump(v, indent + 2)]
                else:
                    out.append(f"{pad}{key}: {cls.scalar(v)}")
            return out
        if isinstance(value, list):
            out = []
            for item in value:
                lines = cls.dump(item, indent + 2)
                first = lines[0][indent + 2 :] if isinstance(item, dict | list) else None
                if first is None:
                    out.append(f"{pad}- {cls.scalar(item)}")
                else:
                    out += [f"{pad}- {first}", *lines[1:]]
            return out
        return [pad + cls.scalar(value)]

    @staticmethod
    def scalar(value: object) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, int | float):
            return str(value)
        if isinstance(value, dict):
            return "{}"
        if isinstance(value, list):
            return "[]"
        # JSON quoting minus its surrogate pairs: YAML wants one escape per code point.
        body = json.dumps(str(value), ensure_ascii=False)
        return "".join(ch if " " <= ch <= "~" else Yaml._escape(ch) for ch in body)

    @staticmethod
    def _escape(ch: str) -> str:
        n = ord(ch)
        if 0xD800 <= n <= 0xDFFF:  # a lone surrogate cannot be written at all
            return "\\ufffd"
        return f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}"


# --------------------------------------------------------------------------- artifacts
class FixArtifacts:
    """Builds every fix file for a report (relative path -> text)."""

    def __init__(self, report: Report) -> None:
        self.report = report
        self.plan = FixPlan(report)
        md_ = report.metadata
        self.header = f"Generated by startup-sbom {__version__} from scan {md_.scan_id}."
        self.dropins: dict[str, DropIn] = {}
        self.upgrades: dict[PackageType, list[Upgrade]] = defaultdict(list)
        self.chmods: list[tuple[str, Fix]] = []  # (path, fix) for "make root-only" config
        self.manual: list[tuple[Fix, str]] = []
        self._classify()

    # ------------------------------------------------------------------ classify
    def _classify(self) -> None:
        for fix in self.plan.fixes:
            if fix.kind == "hardening":
                self._hardening(fix)
            elif fix.kind == "upgrade":
                self._upgrade(fix)
            elif fix.kind == "config" and fix.target.startswith("/"):  # a writable unit file
                if _shell_ok(fix.target, _PATH):
                    self.chmods.append((fix.target, fix))
                else:
                    self.manual.append((fix, "the path has characters that are unsafe in a shell"))
            else:
                self.manual.append((fix, _MANUAL.get(fix.kind, "no file can express this fix")))

    def _hardening(self, fix: Fix) -> None:
        directives = [d for d in fix.directives if _directive_ok(d)]
        if not directives or len(directives) != len(fix.directives):
            self.manual.append((fix, "no systemd directive is known to implement it"))
            return
        written = False
        for sid in fix.services:
            svc = self.plan.services.get(sid)
            unit = _unit_of(svc)
            if unit is None:
                continue
            dropin = self.dropins.setdefault(unit, DropIn(unit))
            for d in directives:
                if all(d != have for have, _ in dropin.directives):
                    dropin.directives.append((d, fix))
            written = True
        if not written:
            self.manual.append((fix, "its services are not systemd units"))

    def _upgrade(self, fix: Fix) -> None:
        pkg = self.plan.packages.get(fix.target)
        if pkg is None or fix.version is None:
            self.manual.append((fix, "the package or its fixed version is not in the report"))
        elif not (_shell_ok(pkg.name, _NAME) and _VERSION.match(fix.version)):
            self.manual.append((fix, "the package name or version has unsafe characters"))
        elif pkg.type not in PackageCommands.SUPPORTED:
            self.manual.append((fix, f"no standard upgrade command for {pkg.type.value} packages"))
        else:
            self.upgrades[pkg.type].append(Upgrade(fix, pkg))

    # ------------------------------------------------------------------ files
    def files(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for unit in sorted(self.dropins):
            dropin = self.dropins[unit]
            out[dropin.path] = dropin.render(self.plan, self.header)
        if self.report.container is not None:
            out[DOCKERFILE] = self.dockerfile(out)
        else:
            out[PLAYBOOK] = self.playbook(out)
        out[README] = self.readme(out)
        return out

    def dockerfile(self, dropins: dict[str, str]) -> str:
        c = self.report.container
        image = c.image if c is not None and c.image else self.report.metadata.target.reference
        out = [
            _comment(f"Startup-SBOM fix suggestions for {image}. {self.header}"),
            "# Paste what you want into the image's Dockerfile and rebuild. Nothing was applied.",
        ]
        base = self._base_image()
        if base:
            out += ["", "# --- Base image", *base]
        for ptype in sorted(self.upgrades, key=lambda t: t.value):
            ups = sorted(self.upgrades[ptype], key=lambda u: u.package.name)
            run = PackageCommands.run_line(ptype, ups)
            out += ["", f"# --- Targeted upgrades ({ptype.value})"]
            for u in ups:
                out.append(_comment(f"{u.fix.id}: {u.fix.action}"))
                out += [_comment(f"  {line}") for line in self.plan.breaks_lines(u.fix)]
            out.append(run if run is not None else "# (no standard upgrade command for this type)")
        if dropins:
            out += ["", "# --- systemd hardening drop-ins (see the systemd/ directory)"]
            for unit in sorted(self.dropins):
                d = self.dropins[unit]
                out.append(f"COPY {json.dumps([d.path, d.install_path])}")
        for path, fix in self.chmods:
            out += ["", _comment(f"{fix.id}: {fix.action}"), f"RUN chmod go-w {shlex.quote(path)}"]
        setuid = self._setuid_candidates()
        if setuid:
            out += ["", "# --- Optional: drop setuid bits nothing on the system needs"]
            for b, chains in setuid:
                out.append(_comment(f"{b.path} is setuid root, no service runs it, and it is"))
                out.append(_comment(f"the way to root in {', '.join(chains)}."))
                out.append("# May break: users or scripts that call it directly.")
                out.append(f"# RUN chmod u-s {shlex.quote(b.path)}")
        user = self._root_entrypoint_chains()
        if user:
            out += [
                "",
                "# --- Optional: run as a non-root user",
                _comment(f"The image runs as root, so a remote exploit lands as root ({user})."),
                "# May break: binding ports below 1024 and writing root-owned paths.",
                "# USER 65532:65532",
            ]
        return "\n".join(out) + "\n"

    def playbook(self, dropins: dict[str, str]) -> str:
        tasks: list[dict[str, object]] = []
        for unit in sorted(self.dropins):
            d = self.dropins[unit]
            fixes = sorted({f.id for _, f in d.directives})
            tasks.append(
                {
                    "name": f"Harden {unit}: " + ", ".join(x for x, _ in d.directives),
                    "ansible.builtin.copy": {
                        "dest": d.install_path,
                        "content": dropins[d.path],
                        "owner": "root",
                        "group": "root",
                        "mode": "0644",
                    },
                    "notify": "Reload systemd",
                    "tags": ["startup-sbom-plan", *fixes],
                }
            )
        for ptype in sorted(self.upgrades, key=lambda t: t.value):
            ups = sorted(self.upgrades[ptype], key=lambda u: u.package.name)
            task = PackageCommands.ansible_task(ptype, ups)
            if task is not None:
                tasks.append(task)
        for path, fix in self.chmods:
            tasks.append(
                {
                    "name": f"{fix.action} (breaks {self.plan.chain_ids(fix)})",
                    "ansible.builtin.file": {"path": path, "mode": "go-w"},
                    "tags": ["startup-sbom-plan"],
                }
            )
        for b, chains in self._setuid_candidates():
            tasks.append(
                {
                    "name": f"Optional: drop the setuid bit of {b.path} ({', '.join(chains)})",
                    "ansible.builtin.file": {"path": b.path, "mode": "u-s"},
                    "tags": ["never", "startup-sbom-optional"],
                }
            )
        play: dict[str, object] = {
            "name": "Startup-SBOM fix plan (review before running)",
            "hosts": "all",
            "become": True,
            "tasks": tasks,
        }
        if self.dropins:
            reload = {
                "name": "Reload systemd",
                "ansible.builtin.systemd_service": {"daemon_reload": True},
            }
            play["handlers"] = [reload]
        head = [
            "---",
            _comment(f"Startup-SBOM fix plan. {self.header}"),
            "# Nothing was applied. Review, then run with --check --diff first.",
            "# Hardened units still need a restart in a maintenance window: they are not",
            "# restarted here. Optional tasks are tagged 'never' and only run with",
            "# --tags startup-sbom-optional.",
        ]
        return "\n".join(head + Yaml.dump([play])) + "\n"

    def readme(self, files: dict[str, str]) -> str:
        plan = self.plan.plan
        out = [
            "# Startup-SBOM fix artifacts",
            "",
            md(self.header, 300),
            "",
            "These files were generated from the report's minimal fix plan. **Nothing has "
            "been applied.** Review each file, test it, and apply it with your usual change "
            "process.",
            "",
        ]
        if plan is None:
            out += ["No fix plan: the report has no breakable attack chain.", ""]
        else:
            out += [
                f"Plan ({md(plan.method)}): {md(plan.note, 300)}.",
                "",
                f"System risk {plan.risk_before:g} -> {plan.risk_after:g}; breaks "
                f"{len(plan.chains_broken)} chain(s).",
                "",
            ]
            rows = [
                [md(f.id, 80), md(f.kind), md(f.action, 200), md(self.plan.chain_ids(f), 200)]
                for f in self.plan.fixes
            ]
            out += [*table(["Fix", "Kind", "Action", "Breaks"], rows), ""]
        out += ["## Files", ""]
        rows = [[f"`{md(p, 200)}`", _PURPOSE.get(p, "systemd drop-in")] for p in sorted(files)]
        rows.append([f"`{README}`", "this file"])
        out += [*table(["File", "Purpose"], rows), ""]
        if self.manual:
            out += ["## Needs a manual change", ""]
            rows = [[md(f.id, 80), md(f.action, 200), md(why)] for f, why in self.manual]
            out += [*table(["Fix", "Action", "Why no file"], rows), ""]
        return "\n".join(out)

    # ------------------------------------------------------------------ suggestions
    def _base_image(self) -> list[str]:
        if not any(t in PackageCommands.OS_TYPES for t in self.upgrades):
            return []
        os_ = self.report.os
        repo = _BASE_IMAGES.get(os_.id)
        out: list[str] = []
        if os_.eol is not None and os_.eol.is_eol:
            out.append(_comment(f"{os_.pretty_name or os_.id} is end-of-life: move to a supported"))
            out.append("# release rather than patching packages one by one.")
        if repo and os_.version_id and _VERSION.match(os_.version_id):
            tag = os_.version_id if os_.id != "alpine" else ".".join(os_.version_id.split(".")[:2])
            out.append("# Rebuilding on the latest point release of the base usually brings the")
            out.append("# upgrades below with it:")
            out.append(f"# FROM {repo}:{tag}")
        return out

    def _setuid_candidates(self) -> list[tuple[Binary, list[str]]]:
        """Setuid-root binaries no service runs that are a step to root in some chain."""
        bins = {b.path: b for b in self.report.binaries}
        threats = {t.id: t for t in self.report.threats}
        found: dict[str, set[str]] = defaultdict(set)
        for c in self.report.attack_chains:
            for s in c.steps:
                t = threats.get(s.threat or "")
                if s.rule not in ("R4", "R5") or t is None:
                    continue
                for path in {*t.binaries, *(p for ps in t.reachability_paths for p in ps)}:
                    b = bins.get(path)
                    if b and b.setuid and b.owner_uid in (0, None) and not b.used_by:
                        found[path].add(c.id)
        return [
            (bins[p], sorted(ids)[:3]) for p, ids in sorted(found.items()) if _shell_ok(p, _PATH)
        ]

    def _root_entrypoint_chains(self) -> str:
        c = self.report.container
        if c is None or (c.user or "root").split(":")[0] not in ("", "root", "0"):
            return ""
        ids = sorted(
            ch.id
            for ch in self.report.attack_chains
            if any(s.from_state == "remote" and s.to_state == "root" for s in ch.steps)
        )
        return ", ".join(ids[:3]) + (f" +{len(ids) - 3}" if len(ids) > 3 else "")


_MANUAL = {
    "remove": "removing a package needs a decision about what replaces it",
    "config": "the change is in how the container or system is run, not in a file here",
}
_PURPOSE = {
    PLAYBOOK: "Ansible playbook: drop-ins, package upgrades, optional setuid removal",
    DOCKERFILE: "Dockerfile lines: base bump, upgrades, drop-ins, setuid, non-root USER",
}
_BASE_IMAGES = {
    "debian": "debian",
    "ubuntu": "ubuntu",
    "alpine": "alpine",
    "fedora": "fedora",
    "rocky": "rockylinux",
    "almalinux": "almalinux",
    "amzn": "amazonlinux",
}


def _directive_ok(directive: str) -> bool:
    m = _DIRECTIVE.match(directive)
    return m is not None and m.group("key") in MAY_BREAK


def _unit_of(svc: Service | None) -> str | None:
    """The systemd unit name to put a drop-in under, if it is a safe, real unit name."""
    if svc is None or svc.init_system is not InitSystem.SYSTEMD:
        return None
    parsed = parse_unit_name(svc.name)
    if parsed is None or parsed.type != "service" or "\\" in svc.name:
        return None
    return svc.name


def render_fixes(report: Report, options: RenderOptions) -> dict[str, bytes]:
    """Every fix artifact of ``report`` as ``relative path -> bytes`` (for ``-f fixes``)."""
    return {p: text.encode("utf-8") for p, text in FixArtifacts(report).files().items()}
