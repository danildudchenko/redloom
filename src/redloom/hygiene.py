"""Secret hygiene: which values are secret, how to keep them out of child processes and output,
and the owner-only file permission helper.

Rules (enforced here and tested in tests/test_hygiene.py):
  * Child processes get an environment built from an allowlist. Provider keys, ``REDLOOM_*``
    variables and anything that looks like a credential are never inherited.
  * Every subprocess Redloom starts goes through ``run_child`` (a test scans ``src/`` for other
    process-spawning calls).
  * Redloom never installs packages at runtime (a test scans ``src/`` for installer commands).
"""

from __future__ import annotations

import getpass
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

# Environment variables that may hold an LLM provider key.
PROVIDER_KEY_ENV_VARS = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "REDLOOM_LLM_API_KEY")
MIN_SECRET_LEN = 8
REDACTED = "[REDACTED:llm-provider-key]"

# The only variables a child process inherits. Enough to find programs and temp dirs.
SAFE_ENV_NAMES = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "USERNAME",
        "USER",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TZ",
    }
)
_SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSW|CREDENTIAL|COOKIE|AUTH|SESSION", re.IGNORECASE)


def is_secret_name(name: str) -> bool:
    upper = name.upper()
    return (
        upper.startswith("REDLOOM_")
        or upper in PROVIDER_KEY_ENV_VARS
        or _SECRET_NAME.search(upper) is not None
    )


def provider_secrets(env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Values of configured LLM provider keys (the names above and ``REDLOOM_LLM_*`` keys).

    Target identity credentials (e.g. ``REDLOOM_ID_ALICE_AUTH``) are deliberately *not* included:
    they must reach the target. They are still never passed to child processes (``child_env``).
    """
    env = os.environ if env is None else env
    found = []
    for name, value in env.items():
        upper = name.upper()
        relevant = upper in PROVIDER_KEY_ENV_VARS or (
            upper.startswith("REDLOOM_LLM_") and _SECRET_NAME.search(upper[len("REDLOOM_LLM_") :])
        )
        if relevant and len(value) >= MIN_SECRET_LEN:
            found.append(value)
    return tuple(sorted(set(found), key=len, reverse=True))


def redact(text: str, secrets: Iterable[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    return text


def redact_bytes(data: bytes, secrets: Iterable[str]) -> bytes:
    for secret in secrets:
        if secret:
            data = data.replace(secret.encode(), REDACTED.encode())
    return data


def contains_secret(data: str | bytes | None, secrets: Iterable[str]) -> bool:
    if not data:
        return False
    if isinstance(data, bytes):
        return any(s and s.encode() in data for s in secrets)
    return any(s and s in data for s in secrets)


def child_env(
    extra: Mapping[str, str] | None = None, *, base: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Environment for a child process: allowlisted names only, never a secret.

    ``extra`` may add variables, but not secret-looking names. Any allowlisted variable whose
    value contains a provider key is dropped too (e.g. a key pasted into PATH by mistake).
    """
    base = os.environ if base is None else base
    env = {k: v for k, v in base.items() if k.upper() in SAFE_ENV_NAMES}
    for name, value in (extra or {}).items():
        if is_secret_name(name):
            raise ValueError(f"refusing to pass secret-looking variable {name!r} to a child")
        env[name] = value
    secrets = provider_secrets(base)
    return {k: v for k, v in env.items() if not contains_secret(v, secrets)}


def run_child(args: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    """The one way Redloom starts a subprocess: no shell, allowlisted environment."""
    if kwargs.pop("shell", False):
        raise ValueError("run_child never uses a shell")
    if "env" in kwargs:
        raise ValueError("run_child builds the environment itself; pass extra_env instead")
    extra = kwargs.pop("extra_env", None)
    return subprocess.run(  # noqa: S603 - argument list, no shell
        list(args), env=child_env(extra), shell=False, **kwargs
    )


def restrict_to_user(path: Path) -> None:
    """Make ``path`` (file or directory) accessible to the current user only."""
    if sys.platform != "win32":
        os.chmod(path, 0o700 if path.is_dir() else 0o600)
        return
    user = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    principal = f"{domain}\\{user}" if domain else user
    grant = f"{principal}:(OI)(CI)F" if path.is_dir() else f"{principal}:(R,W)"
    run_child(
        ["icacls", str(path), "/inheritance:r", "/grant:r", grant],
        check=True,
        capture_output=True,
    )
