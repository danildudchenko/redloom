from pathlib import Path

import pytest

from redloom.config import ConfigError, load_settings


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "redloom.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_without_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # no ./redloom.toml here
    s = load_settings(env={})
    assert s.logging.level == "INFO"
    assert s.logging.format == "text"
    assert s.runs_dir == Path("runs")
    assert s.models.planner is None


def test_toml_file_values(tmp_path):
    cfg = write(
        tmp_path,
        """
runs_dir = "data/runs"
[logging]
level = "DEBUG"
format = "json"
[models]
planner = "anthropic:some-model"
""",
    )
    s = load_settings(cfg, env={})
    assert s.runs_dir == Path("data/runs")
    assert s.logging.level == "DEBUG"
    assert s.logging.format == "json"
    assert s.models.planner == "anthropic:some-model"


def test_env_overrides_file(tmp_path):
    cfg = write(tmp_path, '[logging]\nlevel = "DEBUG"\n[models]\nworker = "a:b"\n')
    s = load_settings(
        cfg,
        env={"REDLOOM_LOG_LEVEL": "warning", "REDLOOM_MODEL_WORKER": "openai:x"},
    )
    assert s.logging.level == "WARNING"
    assert s.models.worker == "openai:x"


def test_empty_env_value_is_ignored(tmp_path):
    cfg = write(tmp_path, '[logging]\nlevel = "DEBUG"\n')
    s = load_settings(cfg, env={"REDLOOM_LOG_LEVEL": ""})
    assert s.logging.level == "DEBUG"


def test_default_file_in_cwd_is_used(tmp_path, monkeypatch):
    write(tmp_path, '[logging]\nformat = "json"\n')
    monkeypatch.chdir(tmp_path)
    assert load_settings(env={}).logging.format == "json"


@pytest.mark.parametrize(
    "text",
    [
        "unknown_key = 1\n",  # unknown keys are errors, not silently ignored
        '[logging]\nlevel = "LOUD"\n',
        '[logging]\nformat = "xml"\n',
        "[models]\nextra = 'x'\n",
        "this is not toml",
    ],
)
def test_invalid_config_raises(tmp_path, text):
    with pytest.raises(ConfigError):
        load_settings(write(tmp_path, text), env={})


def test_missing_explicit_file_raises(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_settings(tmp_path / "nope.toml", env={})


def test_invalid_env_value_raises(tmp_path):
    cfg = write(tmp_path, "")
    with pytest.raises(ConfigError):
        load_settings(cfg, env={"REDLOOM_LOG_FORMAT": "xml"})
