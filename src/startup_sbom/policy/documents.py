"""The two YAML files a user hands in: the policy and the risk exceptions.

Both are parsed with a hardened ``yaml.SafeLoader`` (no tags, no anchors or
aliases), capped in size, and validated by pydantic models that forbid unknown
keys, so a typo is an error instead of a rule that silently never matches.
"""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path
from typing import Annotated, Any, ClassVar, Literal, Self

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    StringConstraints,
    ValidationError,
    model_validator,
)

from startup_sbom.errors import ExceptionsError, InputError, PolicyError
from startup_sbom.models import NonEmptyText, RiskException
from startup_sbom.policy.findings import PolicyField, Vocabulary
from startup_sbom.purls import PurlKey

#: Largest policy or exceptions file read (they are hand-written config).
MAX_FILE_BYTES = 1024 * 1024

RuleId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
Wanted = bool | float | frozenset[str]


class _NoAliasLoader(yaml.SafeLoader):  # type: ignore[misc]
    """SafeLoader that refuses anchors and aliases (no billion-laughs expansion)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(
                None, None, "anchors and aliases are not allowed", event.start_mark
            )
        event = self.peek_event()
        if getattr(event, "anchor", None):
            raise yaml.composer.ComposerError(
                None, None, "anchors and aliases are not allowed", event.start_mark
            )
        return super().compose_node(parent, index)


class YamlDocument(BaseModel):
    """Base for a versioned YAML file: size-capped read, safe parse, strict validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    error: ClassVar[type[InputError]] = InputError
    label: ClassVar[str] = "file"

    version: Literal[1]
    _path: str | None = PrivateAttr(default=None)
    _sha256: str | None = PrivateAttr(default=None)

    @property
    def path(self) -> str | None:
        return self._path

    @property
    def sha256(self) -> str | None:
        return self._sha256

    @classmethod
    def from_file(cls, path: Path) -> Self:
        """Read, parse and validate ``path``; errors name the file and the problem."""
        path = Path(path).expanduser()
        try:
            st = path.stat()
        except OSError as exc:
            raise cls.error(f"cannot open {cls.label} {path}: {exc.strerror or exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise cls.error(f"{cls.label} {path} is not a regular file")
        if st.st_size > MAX_FILE_BYTES:
            raise cls.error(f"{cls.label} {path} is larger than {MAX_FILE_BYTES // 1024} KiB")
        try:
            raw = path.read_bytes()[: MAX_FILE_BYTES + 1]
        except OSError as exc:
            raise cls.error(f"cannot read {cls.label} {path}: {exc.strerror or exc}") from exc
        doc = cls.from_text(raw, source=str(path))
        doc._path = str(path)
        doc._sha256 = hashlib.sha256(raw).hexdigest()
        return doc

    @classmethod
    def from_text(cls, raw: bytes | str, *, source: str = "<text>") -> Self:
        """Parse and validate YAML text (no file access)."""
        if len(raw) > MAX_FILE_BYTES:
            raise cls.error(f"{cls.label} {source} is larger than {MAX_FILE_BYTES // 1024} KiB")
        try:
            data = yaml.load(raw, Loader=_NoAliasLoader)  # noqa: S506 - SafeLoader subclass
        except (yaml.YAMLError, ValueError) as exc:  # ValueError: e.g. a date like 2027-02-30
            raise cls.error(f"{cls.label} {source} is not valid YAML: {exc}") from exc
        except RecursionError as exc:
            raise cls.error(f"{cls.label} {source} is nested too deeply") from exc
        if not isinstance(data, dict):
            raise cls.error(f"{cls.label} {source} must be a mapping with 'version: 1'")
        try:
            return cls.model_validate(data)
        except ValidationError as exc:
            raise cls.error(f"{cls.label} {source} is invalid: {cls._explain(exc)}") from exc
        except InputError as exc:
            raise cls.error(f"{cls.label} {source} is invalid: {exc}") from exc

    @staticmethod
    def _explain(exc: ValidationError) -> str:
        parts = []
        for err in exc.errors()[:5]:
            where = ".".join(str(p) for p in err["loc"]) or "(top level)"
            parts.append(f"{where}: {err['msg']}")
        more = len(exc.errors()) - 5
        return "; ".join(parts) + (f" (+{more} more)" if more > 0 else "")


class PolicyRule(BaseModel):
    """One rule: a set of conditions (ANDed) and what to do when a finding meets them."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: RuleId
    description: NonEmptyText | None = None
    when: dict[str, Any] = Field(min_length=1)
    action: Literal["fail", "warn", "info"]
    _conditions: tuple[tuple[PolicyField, Wanted], ...] = PrivateAttr(default=())

    @model_validator(mode="after")
    def _compile(self) -> PolicyRule:
        fields = Vocabulary.by_name()
        schema = Vocabulary.schema()
        compiled = []
        for name, raw in self.when.items():
            f = fields.get(name)
            if f is None:
                raise ValueError(
                    f"unknown field {name!r} (see `startup-sbom policy fields`: "
                    f"{', '.join(fields)})"
                )
            try:
                compiled.append((f, f.parse(raw, schema)))
            except PolicyError as exc:
                raise ValueError(str(exc)) from None
        self._conditions = tuple(compiled)
        return self

    def matches(self, values: dict[str, object]) -> bool:
        """Whether every condition holds for a finding's values."""
        return all(f.test(wanted, values.get(f.name)) for f, wanted in self._conditions)


class PolicyDocument(YamlDocument):
    """``startup-sbom.policy.yaml``."""

    error: ClassVar[type[InputError]] = PolicyError
    label: ClassVar[str] = "policy"

    rules: list[PolicyRule] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _unique(self) -> PolicyDocument:
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in seen:
                raise ValueError(f"duplicate rule id {rule.id!r}")
            seen.add(rule.id)
        return self


class ExceptionsDocument(YamlDocument):
    """``.startup-sbom-exceptions.yaml``."""

    error: ClassVar[type[InputError]] = ExceptionsError
    label: ClassVar[str] = "exceptions file"

    exceptions: list[RiskException] = Field(default_factory=list, max_length=5000)

    @model_validator(mode="after")
    def _purls(self) -> ExceptionsDocument:
        for i, exc in enumerate(self.exceptions):
            if exc.match.purl is not None and PurlKey.parse(exc.match.purl) is None:
                raise ValueError(f"exceptions.{i}.match.purl is not a valid package URL")
        return self
