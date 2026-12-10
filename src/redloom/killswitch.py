"""Kill switch: stop all agents and all target traffic for a run, immediately.

Triggers (docs/architecture.md section 11), any one is enough:
  1. Ctrl+C or ``/kill`` in the operator CLI  -> ``KillSwitch.trigger(...)`` in-process
  2. ``redloom kill <run>`` from another terminal -> writes the KILL file
  3. creating ``runs/<run_id>/KILL`` by hand     -> detected by ``is_triggered()`` / ``watch()``

The KILL file is the cross-process signal: the proxy addon (separate process) checks it too, so
target traffic stops even if the engine misbehaves. Once triggered, a switch stays triggered;
clearing it (``reset``) is an explicit operator action for resuming a run.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import signal
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

KILL_FILENAME = "KILL"
DEFAULT_POLL_SECONDS = 0.2

log = logging.getLogger("redloom.killswitch")


def kill_file(run_dir: Path) -> Path:
    return Path(run_dir) / KILL_FILENAME


def write_kill_file(run_dir: Path, reason: str, source: str) -> Path:
    """Create the KILL file atomically (used by ``redloom kill`` and in-process triggers)."""
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    target = kill_file(run_dir)
    payload = {
        "reason": reason,
        "source": source,
        "at": datetime.now(UTC).isoformat(),
        "pid": os.getpid(),
    }
    tmp = target.with_suffix(f".tmp-{os.getpid()}-{threading.get_ident()}")
    tmp.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(tmp, target)
    return target


class KillSwitch:
    def __init__(self, run_dir: Path, *, poll_seconds: float = DEFAULT_POLL_SECONDS) -> None:
        self.run_dir = Path(run_dir)
        self.poll_seconds = poll_seconds
        self._lock = threading.Lock()
        self._triggered = False
        self._info: dict[str, Any] | None = None
        self._callbacks: list[Callable[[dict[str, Any]], None]] = []

    @property
    def path(self) -> Path:
        return kill_file(self.run_dir)

    def on_trigger(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """Register a callback; it runs exactly once, when the switch first trips."""
        with self._lock:
            already = self._triggered
            info = self._info
            if not already:
                self._callbacks.append(callback)
        if already and info is not None:
            callback(info)

    def trigger(self, reason: str, source: str = "engine") -> None:
        """Trip the switch in-process and write the KILL file for other processes.

        The first trigger wins: later calls keep the original reason and file content.
        """
        if self._triggered and self.path.exists():
            return
        try:
            write_kill_file(self.run_dir, reason, source)
        except OSError:  # never let a disk error prevent the in-process stop
            log.exception("could not write KILL file; stopping in-process anyway")
        self._fire({"reason": reason, "source": source})

    def is_triggered(self) -> bool:
        if self._triggered:
            return True
        if self.path.exists():
            self._fire(self._read_info())
            return True
        return False

    def _read_info(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        return {"reason": "KILL file present", "source": "file"}

    def _fire(self, info: dict[str, Any]) -> None:
        with self._lock:
            if self._triggered:
                return
            self._triggered = True
            self._info = info
            callbacks, self._callbacks = self._callbacks, []
        log.critical("KILL SWITCH TRIGGERED", extra={"kill": info})
        for callback in callbacks:
            try:
                callback(info)
            except Exception:  # a failing callback must not stop the others
                log.exception("kill switch callback failed")

    @property
    def info(self) -> dict[str, Any] | None:
        return self._info

    async def watch(self) -> dict[str, Any]:
        """Wait until the switch trips (in-process or via the KILL file) and return its info."""
        while not self.is_triggered():
            await asyncio.sleep(self.poll_seconds)
        return self._info or {"reason": "triggered", "source": "unknown"}

    def reset(self) -> None:
        """Explicit operator action (e.g. before ``redloom resume``). Removes the KILL file."""
        with self._lock:
            self._triggered = False
            self._info = None
        self.path.unlink(missing_ok=True)

    def install_signal_handlers(self) -> None:
        """Make Ctrl+C / SIGTERM trip the switch. Call from the main thread."""

        def handler(signum: int, _frame: object) -> None:
            self.trigger(f"signal {signal.Signals(signum).name}", source="signal")

        signal.signal(signal.SIGINT, handler)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, handler)
