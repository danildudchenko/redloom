"""Run-independent settings.

Precedence (lowest to highest): built-in defaults < TOML file < REDLOOM_* environment variables.
Engagement-specific settings (targets, rules, identities) live in the scope file, not here.
Secrets (API keys, identity tokens) are never read into Settings; they stay in the environment.
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

DEFAULT_CONFIG_FILE = Path("redloom.toml")

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]
LogFormat = Literal["text", "json"]


class ConfigError(Exception):
    """Raised when configuration cannot be loaded or is invalid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ModelsConfig(_Strict):
    """Role -> model mapping, as "provider:model" strings. Empty means not configured."""

    planner: str | None = None
    worker: str | None = None
    verifier: str | None = None


class LoggingConfig(_Strict):
    level: LogLevel = "INFO"
    format: LogFormat = "text"


class Settings(_Strict):
    runs_dir: Path = Path("runs")
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    models: ModelsConfig = Field(default_factory=ModelsConfig)


# Environment variable -> (section, key). Section None = top-level key.
_ENV_MAP: dict[str, tuple[str | None, str]] = {
    "REDLOOM_RUNS_DIR": (None, "runs_dir"),
    "REDLOOM_LOG_LEVEL": ("logging", "level"),
    "REDLOOM_LOG_FORMAT": ("logging", "format"),
    "REDLOOM_MODEL_PLANNER": ("models", "planner"),
    "REDLOOM_MODEL_WORKER": ("models", "worker"),
    "REDLOOM_MODEL_VERIFIER": ("models", "verifier"),
}


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"config file not found: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"invalid TOML in {path}: {exc}") from exc


def _apply_env(data: dict[str, Any], env: Mapping[str, str]) -> dict[str, Any]:
    merged: dict[str, Any] = {k: (dict(v) if isinstance(v, dict) else v) for k, v in data.items()}
    for var, (section, key) in _ENV_MAP.items():
        value = env.get(var)
        if value is None or value == "":
            continue
        if key == "level":
            value = value.upper()
        if section is None:
            merged[key] = value
        else:
            target = merged.setdefault(section, {})
            if not isinstance(target, dict):
                raise ConfigError(f"config section [{section}] must be a table")
            target[key] = value
    return merged


def load_settings(
    config_path: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Settings:
    """Load settings.

    If ``config_path`` is given it must exist. Otherwise ``./redloom.toml`` is used when present.
    """
    env = os.environ if env is None else env
    data: dict[str, Any] = {}
    if config_path is not None:
        data = _read_toml(config_path)
    elif DEFAULT_CONFIG_FILE.is_file():
        data = _read_toml(DEFAULT_CONFIG_FILE)

    data = _apply_env(data, env)
    try:
        return Settings.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid configuration:\n{exc}") from exc
