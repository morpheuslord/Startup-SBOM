"""``--ai-redact``: mask file paths and/or package identities before data reaches an LLM.

Masking happens on this machine, on everything the AI layer sends out (tool results,
specialist hand-offs, grounding feedback, live-analyst stage digests).  Each masked
value becomes a token such as ``path#3f9a1b2c4d`` or ``pkg#77e0c2a915``, derived with a
per-run random key, so the provider cannot reverse it by hashing guesses.  The token map
never leaves the process; answers that come back are restored locally, so the stored
assessment reads normally.

* ``paths``: absolute filesystem paths in any text (URLs are left alone);
* ``packages``: package names, source names, package ids/purls and CPEs of the report;
* ``all``: both.

Not masked: vulnerability ids (CVE/GHSA...), versions, scores, threat/chain ids and
service unit names.  The live analyst gets stage titles and numbers only when packages
are masked, because its stage text is produced before the package list is known.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Iterable
from enum import StrEnum
from typing import Any, TypeVar

from pydantic import BaseModel

from startup_sbom.models import Package

T = TypeVar("T", bound=BaseModel)


class RedactMode(StrEnum):
    paths = "paths"
    packages = "packages"
    all = "all"


_URL_OR_PATH = re.compile(
    r"(?P<url>[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+)"
    r"|(?P<path>(?<![\w.~/@-])/[\w.+@%~=-]+(?:/[\w.+@%~=-]*)*)"
)
_TOKEN = re.compile(r"\b(?:path|pkg)#[0-9a-f]{10}\b")
_NAME_CHARS = r"A-Za-z0-9_+\-"


class Redactor:
    """Reversible, per-run masking of paths and package identities in outgoing data."""

    def __init__(self, mode: RedactMode | str, packages: Iterable[Package] = ()) -> None:
        self.mode = RedactMode(mode)
        self._key = secrets.token_bytes(32)
        self._tokens: dict[str, str] = {}  # token -> original
        self._values: dict[str, str] = {}  # original -> token
        self._exact: re.Pattern[str] | None = None
        self._names: re.Pattern[str] | None = None
        if self.masks_packages:
            self._learn(packages)

    @property
    def masks_paths(self) -> bool:
        return self.mode in (RedactMode.paths, RedactMode.all)

    @property
    def masks_packages(self) -> bool:
        return self.mode in (RedactMode.packages, RedactMode.all)

    # ------------------------------------------------------------------ outgoing
    def text(self, value: str) -> str:
        """``value`` with every masked item replaced by its token."""
        out = value
        # paths first: a package name inside a path must not split the path token
        if self.masks_paths:
            out = _URL_OR_PATH.sub(self._path_sub, out)
        if self._exact is not None:
            out = self._exact.sub(lambda m: self._token("pkg", m.group(0)), out)
        if self._names is not None:
            out = self._names.sub(lambda m: self._token("pkg", m.group(0)), out)
        return out

    def data(self, value: Any) -> Any:
        """A masked copy of JSON-like data (dict keys are masked too)."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {
                self.text(k) if isinstance(k, str) else k: self.data(v) for k, v in value.items()
            }
        if isinstance(value, list | tuple):
            return [self.data(v) for v in value]
        return value

    # ------------------------------------------------------------------ incoming
    def restore(self, value: str) -> str:
        """Put the original values back into text that came back from the model."""
        return _TOKEN.sub(lambda m: self._tokens.get(m.group(0), m.group(0)), value)

    def restore_data(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.restore(value)
        if isinstance(value, dict):
            return {
                self.restore(k) if isinstance(k, str) else k: self.restore_data(v)
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self.restore_data(v) for v in value]
        return value

    def restore_model(self, model: T) -> T:
        """A copy of a pydantic model with every token restored."""
        restored = self.restore_data(model.model_dump(mode="json"))
        return type(model).model_validate(restored)

    # ------------------------------------------------------------------ internals
    def _token(self, kind: str, original: str) -> str:
        token = self._values.get(original)
        if token is None:
            mac = hmac.new(self._key, original.encode(), hashlib.sha256).hexdigest()[:10]
            token = f"{kind}#{mac}"
            self._values[original] = token
            self._tokens[token] = original
        return token

    def _path_sub(self, m: re.Match[str]) -> str:
        if m.group("url") is not None:
            return m.group(0)
        return self._token("path", m.group(0))

    def _learn(self, packages: Iterable[Package]) -> None:
        exact: set[str] = set()
        names: set[str] = set()
        for p in packages:
            exact.update(x for x in (p.id, p.purl, *p.cpes) if x)
            names.update(x for x in (p.name, p.source_name) if x)
        if exact:
            alternation = "|".join(re.escape(x) for x in sorted(exact, key=len, reverse=True))
            self._exact = re.compile(alternation)
        if names:
            alternation = "|".join(re.escape(x) for x in sorted(names, key=len, reverse=True))
            # whole names only: not inside a longer name, a token, or a dotted word
            self._names = re.compile(
                rf"(?<![{_NAME_CHARS}.#])(?:{alternation})(?![{_NAME_CHARS}#]|\.[A-Za-z0-9])"
            )
