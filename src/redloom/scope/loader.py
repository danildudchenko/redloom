"""Load and validate a scope file. Redloom refuses to run unless this succeeds."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

import yaml
from pydantic import ValidationError

from redloom.scope.matcher import EntryError, Rule, ScopeMatcher, compile_entry
from redloom.scope.model import ScopeFile

SUPPORTED_VERSION = 1
MAX_SCOPE_FILE_BYTES = 1_000_000
STATE_CHANGING_METHODS = ("POST", "PUT", "PATCH", "DELETE")


class ScopeError(Exception):
    """The scope file is missing or invalid. ``problems`` lists every reason found."""

    def __init__(self, path: Path | str, problems: list[str]) -> None:
        self.path = str(path)
        self.problems = problems
        super().__init__(f"invalid scope file {self.path}: " + "; ".join(problems))


@dataclass(frozen=True)
class Scope:
    path: Path
    data: ScopeFile
    matcher: ScopeMatcher
    approval_methods: tuple[str, ...]  # effective methods that require approval
    disabled_identities: tuple[str, ...] = ()
    warnings: tuple[str, ...] = field(default_factory=tuple)

    @property
    def in_scope_rules(self) -> tuple[Rule, ...]:
        return self.matcher.in_scope

    @property
    def out_of_scope_rules(self) -> tuple[Rule, ...]:
        return self.matcher.out_of_scope


def _format_validation_error(exc: ValidationError) -> list[str]:
    problems = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err["loc"] if part not in ("function-after",))
        loc = loc.replace(".[", "[")
        msg = err["msg"].removeprefix("Value error, ")
        if err["type"] == "missing":
            msg = "is required but missing"
        elif err["type"] == "extra_forbidden":
            msg = "is not a known field (check spelling; unknown fields are not allowed)"
        problems.append(f"{loc or '(top level)'}: {msg}")
    return problems


def _read_yaml(path: Path) -> object:
    if not path.exists():
        raise ScopeError(path, [f"scope file not found: {path}"])
    if not path.is_file():
        raise ScopeError(path, [f"scope path is not a file: {path}"])
    if path.stat().st_size > MAX_SCOPE_FILE_BYTES:
        raise ScopeError(path, [f"scope file is larger than {MAX_SCOPE_FILE_BYTES} bytes"])
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ScopeError(path, [f"scope file is not valid UTF-8: {exc}"]) from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ScopeError(path, [f"invalid YAML: {exc}"]) from exc


def load_scope(
    path: Path | str | None,
    *,
    today: date | None = None,
    env: Mapping[str, str] | None = None,
) -> Scope:
    """Load, validate and compile a scope file. Raises ScopeError with every problem found."""
    if path is None or str(path).strip() == "":
        raise ScopeError("<none>", ["no scope file given; Redloom refuses to run without one"])
    path = Path(path)
    env = os.environ if env is None else env
    today = today or date.today()

    raw = _read_yaml(path)
    if raw is None:
        raise ScopeError(path, ["scope file is empty"])
    if not isinstance(raw, dict):
        raise ScopeError(path, ["scope file must be a YAML mapping at the top level"])
    version = raw.get("version")
    if version is not None and (type(version) is not int or version != SUPPORTED_VERSION):
        raise ScopeError(
            path,
            [f"version: unsupported scope file version {version!r} (supported: 1)"],
        )

    try:
        data = ScopeFile.model_validate(raw)
    except ValidationError as exc:
        raise ScopeError(path, _format_validation_error(exc)) from exc

    problems: list[str] = []
    warnings: list[str] = []
    auth = data.engagement.authorization

    if auth.valid_from > auth.valid_until:
        problems.append(
            "engagement.authorization: valid_from "
            f"({auth.valid_from}) is after valid_until ({auth.valid_until})"
        )
    elif today < auth.valid_from:
        problems.append(
            f"engagement.authorization: authorization starts on {auth.valid_from}; today is {today}"
        )
    elif today > auth.valid_until:
        problems.append(
            f"engagement.authorization: authorization expired on {auth.valid_until}; "
            f"today is {today}"
        )

    if not data.targets.in_scope:
        problems.append("targets.in_scope: must contain at least one entry")

    in_rules: list[Rule] = []
    out_rules: list[Rule] = []
    for list_name, entries, sink in (
        ("in_scope", data.targets.in_scope, in_rules),
        ("out_of_scope", data.targets.out_of_scope, out_rules),
    ):
        for index, entry in enumerate(entries):
            try:
                sink.append(compile_entry(entry, list_name, index))  # type: ignore[arg-type]
            except EntryError as exc:
                problems.append(str(exc))

    approval = data.rules.approval
    if data.engagement.environment == "production" and approval.mode == "allow":
        problems.append(
            "rules.approval.mode: 'allow' is not permitted when engagement.environment is "
            "'production'; use 'ask' or 'block'"
        )

    methods = approval.require_for.methods
    if methods is None:
        methods = (
            list(STATE_CHANGING_METHODS) if data.engagement.environment == "production" else []
        )

    names = [identity.name for identity in data.identities]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        problems.append(f"identities: duplicate names {duplicates}")

    disabled: list[str] = []
    for identity in data.identities:
        if not env.get(identity.auth.value_env):
            disabled.append(identity.name)
            warnings.append(
                f"identities[{identity.name}]: environment variable "
                f"{identity.auth.value_env} is not set; identity disabled"
            )

    if problems:
        raise ScopeError(path, problems)

    matcher = ScopeMatcher(
        in_rules, out_rules, block_private_resolution=data.rules.dns.block_private_resolution
    )
    return Scope(
        path=path,
        data=data,
        matcher=matcher,
        approval_methods=tuple(methods),
        disabled_identities=tuple(disabled),
        warnings=tuple(warnings),
    )
