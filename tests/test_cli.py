import json
import subprocess
import sys

import pytest

from redloom import __version__
from redloom.cli import EXIT_CONFIG, EXIT_OK, EXIT_USAGE, main


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main([]) == EXIT_USAGE
    assert "AUTHORIZED" in capsys.readouterr().out


def test_config_json(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("REDLOOM_MODEL_PLANNER", "anthropic:m")
    assert main(["config", "--json"]) == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["models"]["planner"] == "anthropic:m"
    assert data["logging"]["level"] == "INFO"


def test_bad_config_exit_code(capsys, tmp_path):
    bad = tmp_path / "redloom.toml"
    bad.write_text("nope = 1\n", encoding="utf-8")
    assert main(["--config", str(bad), "config"]) == EXIT_CONFIG
    assert "invalid configuration" in capsys.readouterr().err


def test_console_entry_point_runs():
    # `python -m redloom` exercises the same entry point as the installed `redloom` script.
    result = subprocess.run(
        [sys.executable, "-m", "redloom", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.startswith("redloom ")


def test_proxy_refuses_without_valid_scope(tmp_path, capsys):
    from redloom.cli import EXIT_SCOPE_INVALID, main

    missing = tmp_path / "nope.yaml"
    assert main(["proxy", "--scope", str(missing)]) == EXIT_SCOPE_INVALID
    assert "refusing to start the proxy" in capsys.readouterr().err


def test_proxy_rejects_bad_upstream(tmp_path, capsys):
    from redloom.cli import EXIT_USAGE, main

    from conftest import scope_dict, write_scope

    path = write_scope(tmp_path, scope_dict())
    assert main(["proxy", "--scope", str(path), "--upstream", "burp"]) == EXIT_USAGE
    assert "HOST:PORT" in capsys.readouterr().err


def test_parse_upstream():
    from redloom.cli import _parse_upstream

    assert _parse_upstream("127.0.0.1:8080") == ("127.0.0.1", 8080)
    assert _parse_upstream("[::1]:8080") == ("::1", 8080)
    assert _parse_upstream("host") is None
    assert _parse_upstream("host:0") is None
