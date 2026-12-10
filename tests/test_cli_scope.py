import pytest

from redloom.cli import (
    EXIT_BLOCKED,
    EXIT_NOT_IMPLEMENTED,
    EXIT_OK,
    EXIT_SCOPE_INVALID,
    main,
)

from conftest import scope_dict, write_scope


@pytest.fixture
def scope_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return str(write_scope(tmp_path, scope_dict()))


def test_validate_valid(scope_file, capsys):
    assert main(["scope", "validate", scope_file]) == EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("VALID")
    assert "in_scope[0] url 'https://allowed.test/'" in out


def test_validate_invalid_prints_every_reason(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = scope_dict()
    data["targets"]["in_scope"] = [{"cidr": "10.0.0.0/8"}]
    data["engagement"]["authorization"]["statement"] = ""
    path = write_scope(tmp_path, data)
    assert main(["scope", "validate", str(path)]) == EXIT_SCOPE_INVALID
    err = capsys.readouterr().err
    assert err.startswith("INVALID")
    assert "engagement.authorization.statement" in err


def test_validate_missing_file(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["scope", "validate", "nope.yaml"]) == EXIT_SCOPE_INVALID
    assert "scope file not found" in capsys.readouterr().err


def test_check_allowed_and_blocked(scope_file, capsys):
    assert main(["scope", "check", scope_file, "https://allowed.test/x"]) == EXIT_OK
    assert capsys.readouterr().out.startswith("ALLOWED  https://allowed.test/x")
    assert main(["scope", "check", scope_file, "https://allowed.test@evil.test/"]) == EXIT_BLOCKED
    out = capsys.readouterr().out
    assert out.startswith("BLOCKED")
    assert "userinfo" in out


def test_check_with_resolved_ip(scope_file, capsys):
    args = ["scope", "check", scope_file, "https://allowed.test/", "--resolved-ip", "127.0.0.1"]
    assert main(args) == EXIT_BLOCKED
    assert "DNS rebinding" in capsys.readouterr().out


def test_run_requires_scope_argument(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        main(["run"])
    assert exc.value.code == 2


def test_run_refuses_invalid_scope(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["run", "--scope", "missing.yaml"]) == EXIT_SCOPE_INVALID
    assert "refusing to run" in capsys.readouterr().err


def test_run_with_valid_scope_reports_engine_not_ready(scope_file, capsys):
    assert main(["run", "--scope", scope_file]) == EXIT_NOT_IMPLEMENTED
    assert "scope OK" in capsys.readouterr().out


def _scope_with_identity(tmp_path):
    from conftest import scope_dict, write_scope

    data = scope_dict(
        identities=[
            {
                "name": "alice",
                "role": "customer",
                "auth": {"type": "header", "header": "Authorization", "value_env": "RL_TEST_UNSET"},
            }
        ]
    )
    return write_scope(tmp_path, data)


def test_identity_warnings_hidden_unless_verbose(tmp_path, capsys, monkeypatch):
    from redloom.cli import main

    monkeypatch.delenv("RL_TEST_UNSET", raising=False)
    path = _scope_with_identity(tmp_path)
    for argv in (
        ["scope", "validate", str(path)],
        ["scope", "check", str(path), "https://allowed.test/"],
    ):
        assert main(argv) == 0
        assert "RL_TEST_UNSET" not in capsys.readouterr().err
        assert main([*argv[:2], "--verbose", *argv[2:]]) == 0
        assert "RL_TEST_UNSET" in capsys.readouterr().err


def test_run_warns_when_dns_guard_disabled(tmp_path, capsys):
    from redloom.cli import EXIT_NOT_IMPLEMENTED, main

    from conftest import scope_dict, write_scope

    path = write_scope(tmp_path, scope_dict(rules__dns={"block_private_resolution": False}))
    assert main(["run", "--scope", str(path)]) == EXIT_NOT_IMPLEMENTED
    assert "block_private_resolution is false" in capsys.readouterr().err
    path = write_scope(tmp_path, scope_dict(), name="ok.yaml")
    main(["run", "--scope", str(path)])
    assert "block_private_resolution" not in capsys.readouterr().err
