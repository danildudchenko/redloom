"""Local control API for a running proxy: status, held approvals, kill switch.

Security model (this API can approve risky requests and stop a run, so it is guarded):
  - binds to a loopback address only; anything else is refused at startup
  - a random per-run token, written to ``<run_dir>/api.token`` readable by the current user only,
    sent as ``Authorization: Bearer <token>`` and compared in constant time
  - against browsers and DNS rebinding: the Host header must be exactly
    ``127.0.0.1:<port>`` / ``localhost:<port>`` (or ``[::1]:<port>`` when bound to ::1), any
    request carrying an ``Origin`` header is refused, and no CORS headers are ever sent
  - one small JSON request per connection, with size limits

Endpoints (all need the token):
  GET  /status                     run status: kill switch, budget, pending approvals, counts
  GET  /approvals                  held requests waiting for a decision
  POST /approvals/<id>/approve     release a held request
  POST /approvals/<id>/deny        block a held request
  POST /kill   {"reason": "..."}   same as ``redloom kill``: writes the run's KILL file
"""

from __future__ import annotations

import asyncio
import contextlib
import getpass
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

from redloom.killswitch import write_kill_file
from redloom.proxy.addon import RedloomAddon

TOKEN_FILENAME = "api.token"  # noqa: S105 - a file name, not a secret
INFO_FILENAME = "api.json"
MAX_HEAD_BYTES = 16 * 1024
MAX_BODY_BYTES = 16 * 1024
READ_TIMEOUT = 10.0

_APPROVAL = re.compile(r"^/approvals/(\d{1,9})/(approve|deny)$")


class ControlApiError(Exception):
    pass


def _restrict_to_user(path: Path) -> None:
    """Make ``path`` readable and writable by the current user only."""
    if sys.platform != "win32":
        os.chmod(path, 0o600)
        return
    # Windows: drop inherited ACEs and grant only the current user.
    user = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    principal = f"{domain}\\{user}" if domain else user
    subprocess.run(  # noqa: S603 - fixed program, no shell
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(R,W)"],  # noqa: S607
        check=True,
        capture_output=True,
    )


def write_token(run_dir: Path) -> str:
    run_dir.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    path = run_dir / TOKEN_FILENAME
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(token)
    _restrict_to_user(path)
    return token


def _check_bind_host(host: str) -> None:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ControlApiError(
            f"control API must bind to a loopback IP address (127.0.0.1 or ::1), got {host!r}"
        ) from exc
    if not ip.is_loopback:
        raise ControlApiError(f"control API refuses to bind to non-loopback address {host!r}")


class ControlApi:
    def __init__(self, addon: RedloomAddon, *, host: str = "127.0.0.1", port: int = 0) -> None:
        _check_bind_host(host)
        self.addon = addon
        self.host = host
        self.requested_port = port
        self.token = ""
        self._server: asyncio.Server | None = None

    @property
    def port(self) -> int:
        if self._server is None:
            raise ControlApiError("control API is not running")
        return int(self._server.sockets[0].getsockname()[1])

    @property
    def allowed_hosts(self) -> frozenset[str]:
        port = self.port
        if ":" in self.host:
            return frozenset({f"[{self.host}]:{port}", f"localhost:{port}"})
        return frozenset({f"{self.host}:{port}", f"localhost:{port}"})

    async def start(self) -> ControlApi:
        run_dir = self.addon.run_dir
        self.token = write_token(run_dir)
        self._server = await asyncio.start_server(self._handle, self.host, self.requested_port)
        info = {"url": f"http://{self.host}:{self.port}", "token_file": TOKEN_FILENAME}
        (run_dir / INFO_FILENAME).write_text(json.dumps(info), encoding="utf-8")
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    # ----------------------------------------------------------------- HTTP plumbing

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            status, payload = await asyncio.wait_for(self._serve_one(reader), READ_TIMEOUT)
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
            status, payload = 400, {"error": "bad request"}
        except Exception:  # never leak internals, never crash the proxy
            status, payload = 500, {"error": "internal error"}
        body = json.dumps(payload).encode()
        head = (
            f"HTTP/1.1 {status} {_REASONS.get(status, 'Error')}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Connection: close\r\n\r\n"
        )
        with contextlib.suppress(ConnectionError):
            writer.write(head.encode() + body)
            await writer.drain()
        writer.close()

    async def _serve_one(self, reader: asyncio.StreamReader) -> tuple[int, dict[str, Any]]:
        head = await reader.readuntil(b"\r\n\r\n")
        if len(head) > MAX_HEAD_BYTES:
            return 431, {"error": "headers too large"}
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            return 400, {"error": "bad request line"}
        method, target, _ = parts
        headers: dict[str, list[str]] = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers.setdefault(name.strip().lower(), []).append(value.strip())
        length = int(headers.get("content-length", ["0"])[0])
        if length < 0 or length > MAX_BODY_BYTES:
            return 413, {"error": "body too large"}
        body = await reader.readexactly(length) if length else b""

        # Order matters: refuse browser / rebinding traffic before looking at credentials.
        hosts = headers.get("host", [])
        if len(hosts) != 1 or hosts[0].lower() not in self.allowed_hosts:
            return 421, {"error": "Host header must name this loopback API"}
        if "origin" in headers:
            return 403, {"error": "requests with an Origin header are refused"}
        auth = headers.get("authorization", [])
        presented = auth[0].removeprefix("Bearer ").strip() if len(auth) == 1 else ""
        if not presented or not hmac.compare_digest(presented.encode(), self.token.encode()):
            return 401, {"error": "missing or invalid token"}
        return self._route(method, target, body)

    # ----------------------------------------------------------------- endpoints

    def _route(self, method: str, target: str, body: bytes) -> tuple[int, dict[str, Any]]:
        path = target.split("?", 1)[0]
        if path == "/status":
            return (200, self.status()) if method == "GET" else _not_allowed()
        if path == "/approvals":
            if method != "GET":
                return _not_allowed()
            return 200, {"pending": [p.as_dict() for p in self.addon.gate.pending()]}
        if path == "/kill":
            if method != "POST":
                return _not_allowed()
            reason = "operator kill via control API"
            if body:
                data = json.loads(body)
                if isinstance(data, dict) and isinstance(data.get("reason"), str):
                    reason = data["reason"][:500]
            kill_path = write_kill_file(self.addon.run_dir, reason, source="api")
            self.addon.kill.is_triggered()  # trip in-process now, not at the next poll
            return 200, {"killed": True, "kill_file": str(kill_path)}
        if match := _APPROVAL.match(path):
            if method != "POST":
                return _not_allowed()
            approval_id, action = int(match[1]), match[2]
            if not self.addon.gate.decide(approval_id, action == "approve"):
                return 404, {"error": f"no pending approval {approval_id}"}
            return 200, {"id": approval_id, "decision": action}
        return 404, {"error": "not found"}

    def status(self) -> dict[str, Any]:
        addon = self.addon
        flows = addon.store.counts()
        return {
            "run_id": addon.run_id,
            "engagement": addon.scope.data.engagement.name,
            "kill_switch": {"active": addon.kill.is_triggered(), "info": addon.kill.info},
            "budget": {"limit": addon.governor.budget, "sent": addon.governor.sent},
            "pending_approvals": len(addon.gate.pending()),
            "flows": flows,
        }


def _not_allowed() -> tuple[int, dict[str, Any]]:
    return 405, {"error": "method not allowed"}


_REASONS = {
    200: "OK",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Content Too Large",
    421: "Misdirected Request",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
}
