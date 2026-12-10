import asyncio
import json
import signal
import threading
import time

import pytest

from redloom.cli import EXIT_OK, EXIT_USAGE, main
from redloom.killswitch import KillSwitch, kill_file, write_kill_file


def test_trigger_writes_file_and_fires_callbacks_once(tmp_path):
    ks = KillSwitch(tmp_path)
    calls = []
    ks.on_trigger(calls.append)
    assert not ks.is_triggered()

    ks.trigger("operator pressed /kill", source="cli")
    ks.trigger("second trigger is a no-op")

    assert ks.is_triggered()
    assert len(calls) == 1
    assert calls[0]["reason"] == "operator pressed /kill"
    info = json.loads(kill_file(tmp_path).read_text(encoding="utf-8"))
    assert info["source"] == "cli"


def test_external_kill_file_is_detected(tmp_path):
    ks = KillSwitch(tmp_path)
    calls = []
    ks.on_trigger(calls.append)
    write_kill_file(tmp_path, "from another terminal", source="cli")
    assert ks.is_triggered()
    assert calls == [ks.info]
    assert ks.info["reason"] == "from another terminal"


def test_hand_made_kill_file_with_garbage_still_triggers(tmp_path):
    (tmp_path / "KILL").write_text("stop!!", encoding="utf-8")
    ks = KillSwitch(tmp_path)
    assert ks.is_triggered()
    assert ks.info["source"] == "file"


def test_callback_registered_after_trigger_runs_immediately(tmp_path):
    ks = KillSwitch(tmp_path)
    ks.trigger("x")
    calls = []
    ks.on_trigger(calls.append)
    assert len(calls) == 1


def test_failing_callback_does_not_block_others(tmp_path):
    ks = KillSwitch(tmp_path)
    calls = []
    ks.on_trigger(lambda _info: 1 / 0)
    ks.on_trigger(calls.append)
    ks.trigger("x")
    assert len(calls) == 1


def test_watch_returns_quickly_after_file_appears(tmp_path):
    ks = KillSwitch(tmp_path, poll_seconds=0.05)

    def later():
        time.sleep(0.2)
        write_kill_file(tmp_path, "async", source="test")

    threading.Thread(target=later).start()
    start = time.monotonic()
    info = asyncio.run(asyncio.wait_for(ks.watch(), timeout=5))
    elapsed = time.monotonic() - start
    assert info["reason"] == "async"
    assert elapsed < 1.0  # architecture target: stop within 1 s


def test_reset_clears_switch_and_file(tmp_path):
    ks = KillSwitch(tmp_path)
    ks.trigger("x")
    ks.reset()
    assert not kill_file(tmp_path).exists()
    assert not ks.is_triggered()


def test_signal_handler_trips_switch(tmp_path):
    ks = KillSwitch(tmp_path)
    original_int = signal.getsignal(signal.SIGINT)
    original_term = signal.getsignal(signal.SIGTERM)
    try:
        ks.install_signal_handlers()
        handler = signal.getsignal(signal.SIGINT)
        handler(signal.SIGINT, None)  # simulate Ctrl+C without delivering a real signal
    finally:
        signal.signal(signal.SIGINT, original_int)
        signal.signal(signal.SIGTERM, original_term)
    assert ks.is_triggered()
    assert ks.info["source"] == "signal"


# --- CLI trigger ---------------------------------------------------------------------------------


def test_cli_kill_by_run_dir(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    run_dir = tmp_path / "runs" / "r1"
    run_dir.mkdir(parents=True)
    assert main(["kill", "--run-dir", str(run_dir)]) == EXIT_OK
    assert kill_file(run_dir).exists()
    assert KillSwitch(run_dir).is_triggered()


def test_cli_kill_by_run_id(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "runs" / "r2").mkdir(parents=True)
    assert main(["kill", "r2"]) == EXIT_OK
    assert kill_file(tmp_path / "runs" / "r2").exists()


@pytest.mark.parametrize("run_id", ["missing", "../escape", ".."])
def test_cli_kill_rejects_bad_targets(tmp_path, monkeypatch, run_id):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "runs").mkdir()
    assert main(["kill", run_id]) == EXIT_USAGE
