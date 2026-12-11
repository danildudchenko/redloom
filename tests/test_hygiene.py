"""Secret hygiene: child environments, no runtime installs, provider keys never recorded."""

from __future__ import annotations

import ast
import asyncio
import io
import logging
import re
import sys
from pathlib import Path

import pytest

from redloom import hygiene
from redloom.hygiene import child_env, provider_secrets, run_child
from redloom.logs import clear_secrets, setup_logging

from proxy_harness import AGENT, Origin, make_scope, proxy_request, redloom_proxy

SRC = Path(__file__).resolve().parents[1] / "src" / "redloom"
KEY = "sk-ant-test-hygiene-0123456789"  # synthetic value, not a real key
ENV = {
    "PATH": "/usr/bin",
    "SYSTEMROOT": "C:\\Windows",
    "ANTHROPIC_API_KEY": KEY,
    "OPENAI_API_KEY": "sk-test-openai-000000",  # synthetic
    "REDLOOM_LLM_API_KEY": "sk-test-redloom-0000",  # synthetic
    "REDLOOM_RUNS_DIR": "runs",
    "ADMIN_TOKEN": "identity-secret-value",  # synthetic identity credential
    "AWS_SECRET_ACCESS_KEY": "not-real-either",  # synthetic
    "SOMETHING_ELSE": "x",
}


def test_child_env_is_an_allowlist():
    env = child_env(base=ENV)
    assert env == {"PATH": "/usr/bin", "SYSTEMROOT": "C:\\Windows"}


def test_child_env_refuses_secret_names_in_extra():
    for name in ("ANTHROPIC_API_KEY", "REDLOOM_ANYTHING", "MY_TOKEN", "DB_PASSWORD"):
        with pytest.raises(ValueError, match="secret-looking"):
            child_env({name: "v"}, base=ENV)
    assert child_env({"MODE": "fast"}, base=ENV)["MODE"] == "fast"


def test_child_env_drops_allowlisted_value_that_contains_a_key():
    env = child_env(base={**ENV, "PATH": f"/bin:{KEY}"})
    assert "PATH" not in env


def test_provider_secrets_finds_configured_keys():
    found = provider_secrets(ENV)
    assert KEY in found and "sk-test-openai-000000" in found and "sk-test-redloom-0000" in found
    assert "runs" not in found and "identity-secret-value" not in found
    assert provider_secrets({"REDLOOM_LLM_FALLBACK_KEY": "sk-test-fallback-00"}) == (
        "sk-test-fallback-00",
    )


def test_target_identity_credentials_are_not_provider_keys_but_stay_out_of_children():
    """Identity tokens must reach the target (not blocked as a leak) but never a child process."""
    env = {**ENV, "REDLOOM_ID_ALICE_AUTH": "alice-session-value-123"}  # synthetic
    assert "alice-session-value-123" not in provider_secrets(env)
    assert "REDLOOM_ID_ALICE_AUTH" not in child_env(base=env)


def test_run_child_does_not_inherit_secrets(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("REDLOOM_LLM_API_KEY", "sk-test-redloom-0000")
    monkeypatch.setenv("ADMIN_TOKEN", "identity-secret-value")
    code = "import os, json; print(json.dumps(dict(os.environ)))"
    out = run_child([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
    assert KEY not in out.stdout
    assert "sk-test-redloom-0000" not in out.stdout and "identity-secret-value" not in out.stdout
    assert "REDLOOM_" not in out.stdout


def test_run_child_refuses_shell_and_custom_env():
    with pytest.raises(ValueError):
        run_child(["echo"], shell=True)  # noqa: S604 - asserting it is refused
    with pytest.raises(ValueError):
        run_child(["echo"], env={"A": "b"})


def test_log_output_never_contains_provider_key(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    stream = io.StringIO()
    try:
        setup_logging("INFO", "json", stream=stream)
        logging.getLogger("redloom.test").warning("prompt was %s", f"Bearer {KEY}")
        logging.getLogger("redloom.test").warning("x", extra={"detail": KEY})
    finally:
        clear_secrets()
    assert stream.getvalue() and KEY not in stream.getvalue()


# --------------------------------------------------------------------------- source scans

_SPAWN_ATTRS = {
    ("subprocess", "run"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("subprocess", "getoutput"),
    ("subprocess", "getstatusoutput"),
    ("os", "system"),
    ("os", "popen"),
    ("asyncio", "create_subprocess_exec"),
    ("asyncio", "create_subprocess_shell"),
}


def _source_files():
    files = sorted(SRC.rglob("*.py"))
    assert len(files) > 10
    return files


def test_only_hygiene_module_starts_processes():
    offenders = []
    for path in _source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
                offenders.append(f"{path.name}: from subprocess import")
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                pair = (node.value.id, node.attr)
                spawn = pair in _SPAWN_ATTRS or (
                    node.value.id == "os" and re.match(r"(exec|spawn|posix_spawn)", node.attr)
                )
                if spawn and path.name != "hygiene.py":
                    offenders.append(f"{path.name}:{node.lineno} {pair[0]}.{pair[1]}")
    assert offenders == []


_INSTALL = re.compile(
    r"\b(pip3?|uv|npm|npx|pnpm|yarn|apt|apt-get|apk|dnf|yum|brew|gem|cargo|go)\s+"
    r"(install|add|i|sync|get)\b|ensurepip|import pip\b|from pip\b",
    re.IGNORECASE,
)


def test_no_runtime_package_installs_in_src():
    hits = []
    for path in _source_files():
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if _INSTALL.search(line):
                hits.append(f"{path.name}:{lineno}: {line.strip()}")
    assert hits == []


def test_install_scan_would_catch_an_installer():
    for line in ('run_child(["pip", "install", "x"])', "npm install left-pad", "uv pip install x"):
        assert _INSTALL.search(line.replace('", "', " ")), line


def test_hygiene_module_is_where_run_child_lives():
    assert hygiene.run_child.__module__ == "redloom.hygiene"


# --------------------------------------------------------------------------- proxy


def _all_bytes(run_dir: Path) -> bytes:
    return b"".join(p.read_bytes() for p in run_dir.rglob("*") if p.is_file())


def test_request_carrying_provider_key_is_refused_and_not_recorded(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope, secrets=[KEY]) as proxy:
            for headers, body, url in (
                ({**AGENT, "X-Api-Key": KEY}, b"", f"{origin.base}/a"),
                (AGENT, f"k={KEY}".encode(), f"{origin.base}/b"),
                (AGENT, b"", f"{origin.base}/c?k={KEY}"),
            ):
                resp = await proxy_request(proxy.address, "POST", url, headers, body)
                assert resp.status == 403 and resp.headers["x-redloom-blocked"] == "secret-leak"
            assert origin.seen == []
            rows = proxy.addon.store.rows()
            assert [r["block_category"] for r in rows] == ["secret-leak"] * 3
        await origin.stop()
        assert KEY.encode() not in _all_bytes(tmp_path / "runs" / "run1")

    asyncio.run(scenario())


def test_provider_key_echoed_by_target_is_redacted_in_flows_db(tmp_path: Path):
    async def scenario():
        origin = await Origin(handler=lambda s: (200, {"X-Echo": KEY}, KEY.encode())).start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope, secrets=[KEY]) as proxy:
            resp = await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            assert resp.status == 200
            (row,) = proxy.addon.store.rows()
            assert b"REDACTED" in row["response_body"]
        await origin.stop()
        assert KEY.encode() not in _all_bytes(tmp_path / "runs" / "run1")

    asyncio.run(scenario())
