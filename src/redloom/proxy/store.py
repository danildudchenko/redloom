"""``flows.db``: every request the proxy saw, allowed or blocked, with agent/task tags.

This is run data (it can hold identity tokens and target responses). It lives under the run
directory, which is git-ignored, and is never sent anywhere.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from redloom.hygiene import redact, redact_bytes

MAX_BODY_BYTES = 1_048_576  # stored per body; larger bodies are truncated and flagged

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               REAL NOT NULL,
    run_id           TEXT,
    agent            TEXT,
    task             TEXT,
    ref              TEXT,                   -- X-Redloom-Ref from the tool that sent it
    kind             TEXT NOT NULL,          -- http | connect | server_connect | tcp | provider
    method           TEXT,
    url              TEXT,
    host             TEXT,
    port             INTEGER,
    status           INTEGER,
    blocked          INTEGER NOT NULL DEFAULT 0,
    block_category   TEXT,                   -- out-of-scope | kill-switch | forbidden | ...
    block_reason     TEXT,
    request_headers  TEXT,                   -- JSON list of [name, value]
    request_body     BLOB,
    request_size     INTEGER,                -- original size, even when the stored body is cut
    response_headers TEXT,
    response_body    BLOB,
    response_size    INTEGER,
    truncated        INTEGER NOT NULL DEFAULT 0,
    duration_ms      REAL,
    error            TEXT
);
CREATE INDEX IF NOT EXISTS flows_blocked ON flows(blocked);
CREATE INDEX IF NOT EXISTS flows_ref ON flows(ref);
CREATE TABLE IF NOT EXISTS events (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     REAL NOT NULL,
    kind   TEXT NOT NULL,                    -- approval | backoff | budget | kill | ...
    detail TEXT NOT NULL                     -- JSON
);
-- Hosts seen in traffic (redirects, links, scripts, blocked requests). Coverage only: being
-- listed here never makes a host reachable.
CREATE TABLE IF NOT EXISTS discovered_hosts (
    host       TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    source     TEXT NOT NULL,                -- location | body | blocked-request | connect
    flow_id    INTEGER,
    seen       INTEGER NOT NULL DEFAULT 1
);
-- Operator decisions that add a host to the approved scope (who, when, why).
CREATE TABLE IF NOT EXISTS scope_promotions (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     REAL NOT NULL,
    host   TEXT NOT NULL,
    by     TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS run_info (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


COLUMNS = frozenset(
    [
        "ts",
        "run_id",
        "agent",
        "task",
        "ref",
        "kind",
        "method",
        "url",
        "host",
        "port",
        "status",
        "blocked",
        "block_category",
        "block_reason",
        "request_headers",
        "request_body",
        "request_size",
        "response_headers",
        "response_body",
        "response_size",
        "truncated",
        "duration_ms",
        "error",
    ]
)


def _check_columns(names: Iterable[str]) -> None:
    unknown = set(names) - COLUMNS
    if unknown:
        raise ValueError(f"unknown flows columns: {sorted(unknown)}")


def _headers_json(headers: Iterable[tuple[str, str]] | None) -> str | None:
    if headers is None:
        return None
    return json.dumps([[k, v] for k, v in headers])


def _cap(body: bytes | None) -> tuple[bytes | None, bool]:
    if body is None or len(body) <= MAX_BODY_BYTES:
        return body, False
    return body[:MAX_BODY_BYTES], True


class FlowStore:
    def __init__(self, path: Path, *, readonly: bool = False, secrets: Iterable[str] = ()) -> None:
        """The proxy opens the store read-write; agent tools open it ``readonly``.

        ``secrets`` (LLM provider keys) are replaced by a marker in everything written, so a key
        that leaks into target traffic never lands in flows.db.
        """
        self.path = Path(path)
        self.readonly = readonly
        self.secrets = tuple(s for s in secrets if s)
        self._lock = threading.Lock()
        if readonly:
            uri = f"{self.path.resolve().as_uri()}?mode=ro"
            self._db = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=5000")  # the CLI writes promotions concurrently
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _scrub(self, fields: dict[str, Any]) -> None:
        if not self.secrets:
            return
        for key, value in fields.items():
            if isinstance(value, bytes):
                fields[key] = redact_bytes(value, self.secrets)
            elif isinstance(value, str):
                fields[key] = redact(value, self.secrets)

    def insert(self, **fields: Any) -> int:
        fields.setdefault("ts", time.time())
        for key in ("request_body", "response_body"):
            if key in fields:
                if fields[key] is not None:
                    fields.setdefault(key.replace("body", "size"), len(fields[key]))
                fields[key], truncated = _cap(fields[key])
                if truncated:
                    fields["truncated"] = 1
        for key in ("request_headers", "response_headers"):
            if key in fields:
                fields[key] = _headers_json(fields[key])
        _check_columns(fields)
        self._scrub(fields)
        names = ", ".join(fields)
        marks = ", ".join("?" for _ in fields)
        with self._lock:
            cur = self._db.execute(
                f"INSERT INTO flows ({names}) VALUES ({marks})",  # noqa: S608 - fixed column names
                tuple(fields.values()),
            )
            return int(cur.lastrowid or 0)

    def update(self, flow_id: int, **fields: Any) -> None:
        if "response_body" in fields:
            if fields["response_body"] is not None:
                fields.setdefault("response_size", len(fields["response_body"]))
            fields["response_body"], truncated = _cap(fields["response_body"])
            if truncated:
                fields["truncated"] = 1
        if "response_headers" in fields:
            fields["response_headers"] = _headers_json(fields["response_headers"])
        _check_columns(fields)
        self._scrub(fields)
        assignments = ", ".join(f"{name} = ?" for name in fields)
        with self._lock:
            self._db.execute(
                f"UPDATE flows SET {assignments} WHERE id = ?",  # noqa: S608 - fixed column names
                (*fields.values(), flow_id),
            )

    def event(self, kind: str, **detail: Any) -> None:
        text = redact(json.dumps(detail, default=str), self.secrets)
        with self._lock:
            self._db.execute(
                "INSERT INTO events (ts, kind, detail) VALUES (?, ?, ?)",
                (time.time(), kind, text),
            )

    def rows(self, where: str = "1=1", params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        """Read helper for tests, the control API and agent tools."""
        with self._lock:
            cur = self._db.execute(
                f"SELECT * FROM flows WHERE {where} ORDER BY id",  # noqa: S608 - internal callers
                params,
            )
            names = [c[0] for c in cur.description]
            return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]

    def get(self, flow_id: int) -> dict[str, Any] | None:
        found = self.rows("id = ?", (flow_id,))
        return found[0] if found else None

    def page(
        self, where: str, params: tuple[Any, ...], *, limit: int, offset: int
    ) -> tuple[int, list[dict[str, Any]]]:
        """Total match count plus one page of rows (newest first)."""
        with self._lock:
            total = self._db.execute(
                f"SELECT COUNT(*) FROM flows WHERE {where}",  # noqa: S608 - internal callers
                params,
            ).fetchone()[0]
            cur = self._db.execute(
                f"SELECT * FROM flows WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",  # noqa: S608
                (*params, limit, offset),
            )
            names = [c[0] for c in cur.description]
            return int(total), [dict(zip(names, row, strict=True)) for row in cur.fetchall()]

    def counts(self) -> dict[str, int]:
        with self._lock:
            total, blocked = self._db.execute(
                "SELECT COUNT(*), COALESCE(SUM(blocked), 0) FROM flows"
            ).fetchone()
        return {"total": int(total), "blocked": int(blocked)}

    # ------------------------------------------------------------- discovered / promoted

    def add_discovered(self, hosts: Iterable[str], source: str, flow_id: int | None) -> None:
        now = time.time()
        with self._lock:
            for host in hosts:
                self._db.execute(
                    "INSERT INTO discovered_hosts (host, first_seen, last_seen, source, flow_id) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(host) DO UPDATE SET "
                    "last_seen = excluded.last_seen, seen = seen + 1",
                    (host, now, now, source, flow_id),
                )

    def discovered(self) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._db.execute("SELECT * FROM discovered_hosts ORDER BY host")
            names = [c[0] for c in cur.description]
            return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]

    def add_promotion(self, host: str, by: str, reason: str) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO scope_promotions (ts, host, by, reason) VALUES (?, ?, ?, ?)",
                (time.time(), host, by, reason),
            )
            return int(cur.lastrowid or 0)

    def promotions(self) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._db.execute("SELECT id, ts, host, by, reason FROM scope_promotions")
            names = [c[0] for c in cur.description]
            return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]

    def promotion_marker(self) -> int:
        """Changes whenever a promotion is added (cheap check for the proxy, per request)."""
        with self._lock:
            row = self._db.execute("SELECT COALESCE(MAX(id), 0) FROM scope_promotions").fetchone()
        return int(row[0])

    def set_info(self, **values: str) -> None:
        with self._lock:
            for key, value in values.items():
                self._db.execute(
                    "INSERT OR REPLACE INTO run_info (key, value) VALUES (?, ?)", (key, value)
                )

    def info(self) -> dict[str, str]:
        with self._lock:
            return dict(self._db.execute("SELECT key, value FROM run_info").fetchall())

    def events(self, kind: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if kind is None:
                cur = self._db.execute("SELECT ts, kind, detail FROM events ORDER BY id")
            else:
                cur = self._db.execute(
                    "SELECT ts, kind, detail FROM events WHERE kind = ? ORDER BY id", (kind,)
                )
            return [{"ts": t, "kind": k, **json.loads(d)} for t, k, d in cur.fetchall()]
