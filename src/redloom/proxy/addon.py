"""The Redloom mitmproxy addon: every agent request passes this pipeline, in order.

  1. tag extraction  - read and strip X-Redloom-* headers (never forwarded)
  2. kill switch     - 503, nothing leaves once the switch is tripped
     secret leak     - a request carrying an LLM provider key is refused (and redacted in flows.db)
  3. scope           - destination *and* Host header must be in scope (same matcher as the tools)
  4. forbidden rules - hard denies from the scope file
  5. approval gate   - flow.intercept() until the operator decides; timeout = blocked
  6. noise governor  - rate, concurrency, request budget, backoff on 429/503
  7. identification  - User-Agent suffix / header from the scope file
  8. recording       - flows.db, including every blocked request and the reason

Below the HTTP layer, two more checks run before any socket to the target is opened:
  - ``http_connect``: CONNECT to an out-of-scope host:port is refused (no tunnel is opened).
  - ``server_connect``: the destination is re-checked, the hostname is resolved by Redloom,
    the resolved IP is checked (out-of-scope ranges, DNS rebinding guard) and the connection is
    pinned to that IP so a second DNS answer cannot change it. In upstream (Burp) mode the only
    allowed server connection is the configured upstream proxy.

Anything unexpected fails closed: an exception in a check blocks the request.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import socket
import time
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import Any

from mitmproxy import http, tcp, tls
from mitmproxy.proxy import server_hooks

from redloom.hygiene import contains_secret, provider_secrets
from redloom.killswitch import KillSwitch
from redloom.proxy.approvals import ApprovalGate
from redloom.proxy.governor import BudgetExhausted, Governor
from redloom.proxy.policy import approval_hit, forbidden_hit
from redloom.proxy.store import MAX_BODY_BYTES, FlowStore
from redloom.scope.loader import Scope
from redloom.scope.matcher import Decision
from redloom.scope.promotion import (
    Promotion,
    discovered_in_scope,
    normalise_discovered,
    scope_with_promotions,
)
from redloom.scope.urls import DEFAULT_PORTS, parse_url

log = logging.getLogger("redloom.proxy")

TAG_PREFIX = "x-redloom-"
TAG_AGENT = "X-Redloom-Agent"
TAG_TASK = "X-Redloom-Task"
TAG_RUN = "X-Redloom-Run"
TAG_REF = "X-Redloom-Ref"  # opaque id a tool uses to find its own row in flows.db
BLOCK_HEADER = "X-Redloom-Blocked"
_TAG_VALUE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")

Resolver = Callable[[str, int], Awaitable[list[str]]]

MAX_DISCOVERED_PER_FLOW = 200
DISCOVERY_HEADERS = frozenset({"location", "content-location", "refresh", "link"})
TEXT_TYPES = ("text/", "javascript", "json", "xml", "html", "css")
_URL_HOST = re.compile(
    r"(?:\b(?:https?|wss?):)?//(\[[0-9A-Fa-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}\.)+[A-Za-z][A-Za-z0-9-]{0,62})(?::(\d{1,5}))?(?![\w.-])"
)


def hosts_in_text(text: str) -> list[str]:
    """``host`` or ``host:port`` from absolute or scheme-relative URLs (regex only; nothing is
    resolved)."""
    return [m[1] + (f":{m[2]}" if m[2] else "") for m in _URL_HOST.finditer(text)]


def file_sha256(path: Path | str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = list(dict.fromkeys(str(info[4][0]) for info in infos))
    return sorted(ips, key=lambda ip: ":" in ip)  # IPv4 first


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


class Blocked(Exception):
    def __init__(self, status: int, category: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.category = category
        self.reason = reason


class RedloomAddon:
    def __init__(
        self,
        scope: Scope,
        run_dir: Path,
        *,
        run_id: str | None = None,
        store: FlowStore | None = None,
        allow_untagged: bool = False,
        upstream: tuple[str, int] | None = None,
        resolver: Resolver = system_resolver,
        provider_hosts: Iterable[tuple[str, int]] = (),
        secrets: Iterable[str] | None = None,
    ) -> None:
        self.scope = scope
        self.run_dir = Path(run_dir)
        self.run_id = run_id or self.run_dir.name
        # LLM provider keys: never sent to the target, never written to flows.db.
        self.secrets = tuple(secrets) if secrets is not None else provider_secrets()
        self.store = store or FlowStore(self.run_dir / "flows.db", secrets=self.secrets)
        self.allow_untagged = allow_untagged
        self.upstream = upstream
        self.resolver = resolver
        # LLM provider endpoints (Docker mode): TLS passthrough, metadata-only records.
        self.provider_hosts = frozenset((h.lower(), int(p)) for h, p in provider_hosts)
        for host, port in self.provider_hosts:
            if any(
                scope.matcher.check_connection(scheme, host, port).allowed
                for scheme in DEFAULT_PORTS
            ):
                raise ValueError(f"provider host {host}:{port} must not be in the target scope")
        # Approved scope = scope file + operator promotions. Discovered hosts are never added here.
        self.base_scope = scope
        self._promo_marker = -1
        self.store.set_info(
            run_id=self.run_id,
            scope_path=str(Path(scope.path).resolve()),
            scope_sha256=file_sha256(scope.path),
            provider_hosts=json.dumps(sorted(self.provider_hosts)),
        )
        self._refresh_scope()
        self.kill = KillSwitch(self.run_dir)
        rules = scope.data.rules
        self.gate = ApprovalGate(rules.approval.timeout_seconds)
        self.governor = Governor(
            requests_per_second=rules.rate_limit.requests_per_second,
            burst=rules.rate_limit.burst,
            max_concurrency=rules.rate_limit.max_concurrency,
            budget=rules.request_budget,
        )
        self._active: set[http.HTTPFlow] = set()
        self._watcher: asyncio.Task[Any] | None = None

    # ----------------------------------------------------------------- lifecycle

    def running(self) -> None:
        self._watcher = asyncio.get_running_loop().create_task(self._watch_kill())

    def done(self) -> None:
        if self._watcher is not None:
            self._watcher.cancel()

    async def _watch_kill(self) -> None:
        info = await self.kill.watch()
        denied = self.gate.deny_all("killed")
        for flow in list(self._active):
            if flow.killable:
                flow.kill()
        self.store.event("kill", info=info, denied_approvals=denied, killed=len(self._active))
        log.critical("kill switch: proxy is refusing all traffic", extra={"kill": info})

    # ----------------------------------------------------------------- scope / discovery

    def _refresh_scope(self) -> None:
        """Pick up operator promotions written to flows.db since the last check."""
        marker = self.store.promotion_marker()
        if marker == self._promo_marker:
            return
        promos = [Promotion(**row) for row in self.store.promotions()]
        scope, refused = scope_with_promotions(self.base_scope, promos, never=self.provider_hosts)
        for promo, why in refused:
            self.store.event("promotion-refused", id=promo.id, host=promo.host, reason=why)
            log.warning("ignoring scope promotion %s (%s): %s", promo.id, promo.host, why)
        self.scope = scope
        self._promo_marker = marker

    def _in_scope_host(self, entry: str) -> bool:
        return discovered_in_scope(self.scope, entry)

    def _discover(self, hosts: Iterable[str], source: str, flow_id: int | None) -> None:
        """Record hosts outside the approved scope. Pure string parsing: no DNS, no requests."""
        found = []
        for raw in hosts:
            host = normalise_discovered(raw)
            if host and host not in found and not self._in_scope_host(host):
                found.append(host)
            if len(found) >= MAX_DISCOVERED_PER_FLOW:
                break
        if found:
            self.store.add_discovered(found, source, flow_id)

    def _discover_from_response(self, flow: http.HTTPFlow, row: int) -> None:
        resp = flow.response
        if resp is None:
            return
        header_text = " ".join(
            v for k, v in resp.headers.items(multi=True) if k.lower() in DISCOVERY_HEADERS
        )
        self._discover(hosts_in_text(header_text), "header", row)
        ctype = resp.headers.get("content-type", "").lower()
        if ctype and not any(t in ctype for t in TEXT_TYPES):
            return
        if len(resp.raw_content or b"") > MAX_BODY_BYTES:
            return
        try:
            text = resp.get_text(strict=False) or ""
        except Exception:  # undecodable body: nothing to discover
            return
        self._discover(hosts_in_text(text), "body", row)

    # ----------------------------------------------------------------- helpers

    def _block(
        self, flow: http.HTTPFlow, exc: Blocked, *, agent: str | None, task: str | None, kind="http"
    ) -> None:
        ref = flow.metadata.get("redloom_ref")
        flow.response = http.Response.make(
            exc.status,
            f"Blocked by Redloom ({exc.category}): {exc.reason}\n",
            {"Content-Type": "text/plain; charset=utf-8", BLOCK_HEADER: exc.category},
        )
        self.store.insert(
            run_id=self.run_id,
            agent=agent,
            task=task,
            ref=ref,
            kind=kind,
            method=flow.request.method,
            url=flow.request.url,
            host=flow.request.host,
            port=flow.request.port,
            status=exc.status,
            blocked=1,
            block_category=exc.category,
            block_reason=exc.reason,
            request_headers=flow.request.headers.items(multi=True),
            request_body=flow.request.raw_content,
        )
        if exc.category == "out-of-scope":
            req = flow.request
            self._discover([f"{_host_for_url(req.host)}:{req.port}"], f"blocked-{kind}", None)
        log.warning(
            "blocked %s %s: %s (%s)",
            flow.request.method,
            flow.request.url,
            exc.category,
            exc.reason,
        )

    def _take_tags(self, flow: http.HTTPFlow) -> tuple[str, str | None]:
        headers = flow.request.headers
        agent, task, run = headers.get(TAG_AGENT), headers.get(TAG_TASK), headers.get(TAG_RUN)
        ref = headers.get(TAG_REF)
        if ref is not None and _TAG_VALUE.match(ref):
            flow.metadata["redloom_ref"] = ref
        for name in {k for k in headers if k.lower().startswith(TAG_PREFIX)}:
            del headers[name]  # removes every value of this header, any case
        for label, value in (("agent", agent), ("task", task), ("run", run), ("ref", ref)):
            if value is not None and not _TAG_VALUE.match(value):
                raise Blocked(400, "bad-tag", f"invalid {label} tag")
        if run is not None and run != self.run_id:
            raise Blocked(400, "bad-tag", f"run tag {run!r} does not match this run")
        if agent is None:
            if not self.allow_untagged:
                raise Blocked(403, "untagged", "request has no X-Redloom-Agent tag")
            agent = "operator"
        return agent, task

    def _check_kill(self) -> None:
        if self.kill.is_triggered():
            raise Blocked(503, "kill-switch", "kill switch is active")

    def _check_secret_leak(self, flow: http.HTTPFlow) -> None:
        """An LLM provider key must never be sent to the target (prompt-injected exfiltration)."""
        req = flow.request
        parts: list[str | bytes | None] = [req.url, req.raw_content]
        parts += [f"{k}: {v}" for k, v in req.headers.items(multi=True)]
        if any(contains_secret(part, self.secrets) for part in parts):
            raise Blocked(403, "secret-leak", "request contains an LLM provider key")

    def _check_scope(self, flow: http.HTTPFlow) -> Decision:
        req = flow.request
        dest = f"{req.scheme}://{_host_for_url(req.host)}:{req.port}{req.path}"
        decision = self.scope.matcher.check(dest)
        if not decision.allowed:
            raise Blocked(403, "out-of-scope", decision.reason)
        host_header = req.host_header
        if host_header:
            authority = host_header
            if not re.search(r":\d+$", authority.rsplit("]", 1)[-1]):
                authority = f"{authority}:{req.port}"  # no port given: same as destination
            vhost = self.scope.matcher.check(f"{req.scheme}://{authority}{req.path}")
            if not vhost.allowed:
                raise Blocked(403, "out-of-scope", f"Host header {host_header!r}: {vhost.reason}")
        return decision

    # ----------------------------------------------------------------- HTTP pipeline

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None or flow.error is not None:
            return
        agent: str | None = None
        task: str | None = None
        try:
            self._refresh_scope()
            agent, task = self._take_tags(flow)
            self._check_kill()
            self._check_secret_leak(flow)
            decision = self._check_scope(flow)
            parsed = parse_url(decision.url)
            if hit := forbidden_hit(self.scope, flow.request.method, parsed):
                raise Blocked(403, "forbidden", hit.rule)
            body_size = len(flow.request.raw_content or b"")
            if hit := approval_hit(self.scope, flow.request.method, parsed, body_size):
                await self._approve(flow, agent, task, hit.rule)
            try:
                await self.governor.acquire()
            except BudgetExhausted as exc:
                self.store.event("budget", sent=self.governor.sent)
                raise Blocked(429, "budget", str(exc)) from exc
            flow.metadata["redloom_slot"] = True
            try:
                self._check_kill()
            except Blocked:
                self._release(flow)
                raise
        except Blocked as exc:
            self._block(flow, exc, agent=agent, task=task)
            return
        except Exception:  # fail closed
            log.exception("proxy check failed; blocking request")
            self._block(
                flow, Blocked(500, "internal-error", "Redloom check failed"), agent=agent, task=task
            )
            return
        self._identify(flow)
        self._active.add(flow)
        flow.metadata["redloom_started"] = time.monotonic()
        flow.metadata["redloom_id"] = self.store.insert(
            run_id=self.run_id,
            agent=agent,
            task=task,
            ref=flow.metadata.get("redloom_ref"),
            kind="http",
            method=flow.request.method,
            url=flow.request.url,
            host=flow.request.host,
            port=flow.request.port,
            request_headers=flow.request.headers.items(multi=True),
            request_body=flow.request.raw_content,
        )

    async def _approve(self, flow: http.HTTPFlow, agent: str, task: str | None, why: str) -> None:
        mode = self.scope.data.rules.approval.mode
        if mode == "allow":
            self.store.event("approval", verdict="auto-allowed", url=flow.request.url, reason=why)
            return
        if mode == "block":
            raise Blocked(403, "approval-required", f"{why}; approval mode is 'block'")
        flow.intercept()
        try:
            item, verdict = await self.gate.wait(
                method=flow.request.method, url=flow.request.url, agent=agent, task=task, reason=why
            )
        finally:
            flow.resume()
        self.store.event("approval", id=item.id, verdict=verdict, url=item.url, reason=why)
        if verdict != "approved":
            raise Blocked(403, f"approval-{verdict}", f"{why}; operator verdict: {verdict}")
        self._check_kill()

    def _identify(self, flow: http.HTTPFlow) -> None:
        ident = self.scope.data.identification
        if ident.user_agent_suffix:
            ua = flow.request.headers.get("User-Agent", "")
            if not ua.endswith(ident.user_agent_suffix):  # replays already carry it
                flow.request.headers["User-Agent"] = f"{ua} {ident.user_agent_suffix}".strip()
        if ident.header:
            flow.request.headers[ident.header.name] = ident.header.value

    def _release(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.pop("redloom_slot", False):
            self.governor.release()
        self._active.discard(flow)

    def _duration(self, flow: http.HTTPFlow) -> float | None:
        started = flow.metadata.get("redloom_started")
        return None if started is None else (time.monotonic() - started) * 1000

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """A target must not be able to forge Redloom headers (e.g. a fake block)."""
        if flow.response is not None and flow.metadata.get("redloom_id") is not None:
            headers = flow.response.headers
            for name in {k for k in headers if k.lower().startswith(TAG_PREFIX)}:
                del headers[name]

    def response(self, flow: http.HTTPFlow) -> None:
        row = flow.metadata.get("redloom_id")
        if row is None or flow.response is None:
            return
        self._release(flow)
        status = flow.response.status_code
        if (backoff := self.governor.observe(status)) is not None:
            self.store.event("backoff", status=status, seconds=backoff, url=flow.request.url)
        self.store.update(
            row,
            status=status,
            response_headers=flow.response.headers.items(multi=True),
            response_body=flow.response.raw_content,
            duration_ms=self._duration(flow),
        )
        try:
            self._discover_from_response(flow, row)
        except Exception:  # discovery is best effort; it never affects traffic
            log.exception("host discovery failed")

    def error(self, flow: http.HTTPFlow) -> None:
        row = flow.metadata.get("redloom_id")
        self._release(flow)
        if row is not None and flow.error is not None:
            self.store.update(row, error=flow.error.msg, duration_ms=self._duration(flow))

    # ----------------------------------------------------------------- below HTTP

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """CONNECT host:port. Refuse before any tunnel or server socket exists."""
        ref = flow.request.headers.get(TAG_REF)
        if ref is not None and _TAG_VALUE.match(ref):
            flow.metadata["redloom_ref"] = ref
        agent = flow.request.headers.get(TAG_AGENT)
        agent = agent if agent is not None and _TAG_VALUE.match(agent) else None
        try:
            self._refresh_scope()
            self._check_kill()
            host, port = flow.request.host, flow.request.port
            if (host.lower(), port) in self.provider_hosts:
                # Metadata only: never headers, bodies, prompts or API keys.
                self.store.insert(run_id=self.run_id, kind="provider", host=host, port=port)
                return
            decisions = [
                self.scope.matcher.check_connection(scheme, host, port) for scheme in DEFAULT_PORTS
            ]
            if not any(d.allowed for d in decisions):
                raise Blocked(403, "out-of-scope", decisions[0].reason)
        except Blocked as exc:
            self._block(flow, exc, agent=agent, task=None, kind="connect")
        except Exception:
            log.exception("CONNECT check failed; blocking")
            self._block(
                flow, Blocked(500, "internal-error", "Redloom check failed"), agent=None, task=None
            )

    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        server = data.server
        try:
            self._refresh_scope()
            reason = await self._check_server(server)
        except Exception:
            log.exception("server connection check failed; blocking")
            reason = "Redloom check failed"
        if reason is not None:
            server.error = f"Blocked by Redloom: {reason}"
            host, port = server.address or ("", 0)
            self.store.insert(
                run_id=self.run_id,
                kind="server_connect",
                host=str(host),
                port=int(port),
                blocked=1,
                block_category="kill-switch" if "kill switch" in reason else "out-of-scope",
                block_reason=reason,
            )
            log.warning("blocked server connection to %s:%s: %s", host, port, reason)

    async def _check_server(self, server: Any) -> str | None:
        """Return a block reason, or None. May pin ``server.address`` to a checked IP."""
        if self.kill.is_triggered():
            return "kill switch is active"
        if server.address is None:
            return "no destination address"
        host, port = server.address
        if (str(host).lower(), int(port)) in self.provider_hosts and server.via is None:
            return None  # TLS passthrough to the configured LLM provider (ignore_hosts)
        if self.upstream is not None:
            # Upstream (Burp) mode: mitmproxy only ever connects to the upstream proxy itself.
            if (str(host), int(port)) == self.upstream and server.via is None:
                return None
            return f"upstream mode only allows connections to {self.upstream[0]}:{self.upstream[1]}"
        names = [str(host)]
        if server.sni and server.sni != host:
            names.append(server.sni)  # TLS server name must be in scope too
        candidates = [str(host)] if _is_ip(str(host)) else await self.resolver(str(host), port)
        if not candidates:
            return f"{host!r} did not resolve"
        first_reason = None
        for ip in candidates:
            ok = True
            for name in names:
                decisions = [
                    self.scope.matcher.check_connection(scheme, name, port, resolved_ip=ip)
                    for scheme in DEFAULT_PORTS
                ]
                if not any(d.allowed for d in decisions):
                    first_reason = first_reason or decisions[0].reason
                    ok = False
                    break
            if ok:
                server.address = (ip, port)  # pin: connect to exactly the address we checked
                return None
        return first_reason

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Pass TLS to a configured LLM provider through without decrypting it.

        Decided on the *destination* of the tunnel only (already checked in ``http_connect``),
        never on the client's SNI: mitmproxy's own ``ignore_hosts`` also matches SNI and Host
        headers, which would let a client tunnel to an in-scope target uninspected by sending a
        provider's SNI. Redloom therefore leaves ``ignore_hosts`` empty.
        """
        address = data.context.server.address
        if address is None:
            return
        if (str(address[0]).lower(), int(address[1])) in self.provider_hosts:
            data.ignore_connection = True

    def tcp_start(self, flow: tcp.TCPFlow) -> None:
        """Raw TCP inside a tunnel is not something agents need; refuse it."""
        self.store.insert(
            run_id=self.run_id,
            kind="tcp",
            host=str(flow.server_conn.address[0]) if flow.server_conn.address else None,
            port=int(flow.server_conn.address[1]) if flow.server_conn.address else None,
            blocked=1,
            block_category="raw-tcp",
            block_reason="non-HTTP traffic is not allowed",
        )
        flow.kill()

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        if self.kill.is_triggered() and flow.killable:
            flow.kill()
