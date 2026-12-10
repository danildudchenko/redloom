"""Pin the mitmproxy behaviours Redloom's design relies on, against the installed version.

These run plain mitmproxy (no Redloom addon unless stated) so a mitmproxy upgrade that changes
any of them fails here first, with a clear name, instead of silently weakening scope enforcement.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from mitmproxy import flowfilter
from mitmproxy.addons.blocklist import parse_spec
from mitmproxy.options import Options
from mitmproxy.test import tflow
from mitmproxy.tools.dump import DumpMaster

from redloom.proxy.runner import ProxySettings, safe_options

from proxy_harness import (
    AGENT,
    LOCAL,
    Origin,
    TcpListener,
    make_scope,
    proxy_connect,
    proxy_request,
    redloom_proxy,
)


class _Probe:
    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.requests: list[str] = []
        self.hold_first = False

    def running(self) -> None:
        self.started.set()

    async def request(self, flow) -> None:
        self.requests.append(flow.request.pretty_url)
        if self.hold_first and len(self.requests) == 1:
            flow.intercept()
            self.held = flow


@contextlib.asynccontextmanager
async def plain_mitmproxy(tmp_path: Path, **options: Any) -> AsyncIterator[tuple[Any, _Probe]]:
    master = DumpMaster(Options(), with_termlog=False, with_dumper=False)
    master.options.update(
        listen_host=LOCAL, listen_port=0, confdir=str(tmp_path / "mitm"), **options
    )
    probe = _Probe()
    master.addons.add(probe)
    task = asyncio.get_running_loop().create_task(master.run())
    await asyncio.wait_for(probe.started.wait(), 10)
    host, port = master.addons.get("proxyserver").listen_addrs()[0][:2]
    try:
        yield (host, port), probe
    finally:
        master.shutdown()
        await task


def run(coro):
    return asyncio.run(coro)


def test_pinned_against_mitmproxy_12():
    """The behaviours below were verified on 12.x (and earlier on 11.0.2, unchanged)."""
    from mitmproxy.version import VERSION

    assert VERSION.split(".")[0] == "12"


# --------------------------------------------------------------------------- ignore_hosts


def test_ignore_hosts_passes_traffic_through_uninspected(tmp_path: Path):
    """``ignore_hosts`` is NOT a blocklist: matching traffic is tunnelled untouched and no addon
    ever sees a request. Using it as 'scope' would let everything it matches through."""

    async def scenario():
        target = await TcpListener().start()
        async with plain_mitmproxy(tmp_path, ignore_hosts=[".*"]) as (proxy, probe):
            resp, reader, writer = await proxy_connect(proxy, f"{LOCAL}:{target.port}")
            assert resp.status == 200
            writer.write(b"GET /through-the-tunnel HTTP/1.1\r\n\r\n")
            await writer.drain()
            echoed = await asyncio.wait_for(reader.read(4096), 5)
            writer.close()
            assert b"/through-the-tunnel" in echoed  # reached the target verbatim
            assert target.connections == 1
            assert probe.requests == []  # no request hook: invisible to addons

    run(scenario())


def test_redloom_options_never_ignore_hosts():
    opts = safe_options(ProxySettings())
    assert opts["ignore_hosts"] == [] and opts["allow_hosts"] == []
    assert opts["tcp_hosts"] == [] and opts["udp_hosts"] == []
    assert opts["rawtcp"] is False and opts["http3"] is False
    assert opts["connection_strategy"] == "lazy"
    assert opts["listen_host"] == "127.0.0.1"


def test_redloom_options_are_applied_to_the_running_master(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            options = proxy.master.options
            assert options.connection_strategy == "lazy"
            assert list(options.ignore_hosts) == [] and options.rawtcp is False
            assert options.confdir == str(tmp_path / "mitm")  # CA not written to ~/.mitmproxy

    run(scenario())


# --------------------------------------------------------------------------- block_list


def test_block_list_exists_and_blocks_matching_flows():
    spec = parse_spec("/~d evil.test/403")
    assert spec.status_code == 403
    assert spec.matches(tflow.tflow(req=_req("evil.test")))


def test_block_list_domain_filter_is_a_substring_regex_not_a_scope_check():
    """Why Redloom uses its own matcher: ``~d`` is an unanchored regex on the host."""
    allow_like = flowfilter.parse("~d allowed.test")
    assert allow_like(tflow.tflow(req=_req("allowed.test.attacker.example")))
    assert allow_like(tflow.tflow(req=_req("notallowed.test")))
    assert allow_like(tflow.tflow(req=_req("allowedXtest")))  # '.' is a regex wildcard


def _req(host: str):
    from mitmproxy.test import tutils

    return tutils.treq(host=host, port=80, scheme=b"http", authority=b"")


# --------------------------------------------------------------------------- connection strategy


def test_eager_strategy_connects_on_connect_before_any_request(tmp_path: Path):
    """mitmproxy's default ('eager') opens the server socket as soon as CONNECT arrives, before
    any request can be inspected. Redloom sets 'lazy' and also checks CONNECT itself."""

    async def scenario():
        target = await TcpListener().start()
        async with plain_mitmproxy(tmp_path, connection_strategy="eager") as (proxy, _):
            _, _, writer = await proxy_connect(proxy, f"{LOCAL}:{target.port}")
            await asyncio.sleep(0.3)
            writer.close()
            assert target.connections == 1
        lazy_target = await TcpListener().start()
        async with plain_mitmproxy(tmp_path, connection_strategy="lazy") as (proxy, _):
            _, _, writer = await proxy_connect(proxy, f"{LOCAL}:{lazy_target.port}")
            await asyncio.sleep(0.3)
            writer.close()
            assert lazy_target.connections == 0

    run(scenario())


# --------------------------------------------------------------------------- intercept


def test_flow_intercept_holds_until_resume(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        async with plain_mitmproxy(tmp_path) as (proxy, probe):
            probe.hold_first = True
            pending = asyncio.ensure_future(proxy_request(proxy, "GET", f"{origin.base}/held"))
            while not probe.requests:
                await asyncio.sleep(0.02)
            await asyncio.sleep(0.3)
            assert not origin.seen  # intercepted: not forwarded
            probe.held.resume()
            resp = await asyncio.wait_for(pending, 5)
            assert resp.status == 200 and len(origin.seen) == 1

    run(scenario())


# --------------------------------------------------------------------------- upstream mode


class FakeUpstream(Origin):
    """Stands in for Burp: records what the upstream proxy receives, answers 200."""


def test_upstream_mode_sends_absolute_form_to_upstream_proxy(tmp_path: Path):
    async def scenario():
        upstream = await FakeUpstream().start()
        async with plain_mitmproxy(tmp_path, mode=[f"upstream:http://{LOCAL}:{upstream.port}"]) as (
            proxy,
            _,
        ):
            resp = await proxy_request(proxy, "GET", "http://app.test/x")
            assert resp.status == 200
            assert upstream.seen[0].line == "GET http://app.test/x HTTP/1.1"

    run(scenario())


def test_redloom_upstream_mode_checks_scope_before_burp(tmp_path: Path):
    """In Burp mode the scope, tag stripping and kill switch all apply before the request reaches
    the upstream proxy; out-of-scope requests never reach it."""

    async def scenario():
        burp = await FakeUpstream().start()
        scope = make_scope(tmp_path, [{"url": "http://app.test/"}])
        async with redloom_proxy(tmp_path, scope, upstream=(LOCAL, burp.port)) as proxy:
            ok = await proxy_request(proxy.address, "GET", "http://app.test/x", AGENT)
            assert ok.status == 200
            assert burp.seen[0].line == "GET http://app.test/x HTTP/1.1"
            assert not [k for k in burp.seen[0].headers if k.startswith("x-redloom")]
            blocked = await proxy_request(proxy.address, "GET", "http://evil.test/x", AGENT)
            assert blocked.status == 403
            assert len(burp.seen) == 1

    run(scenario())


def test_ignore_hosts_also_matches_client_sni(tmp_path: Path):
    """Why Redloom does not use ignore_hosts for LLM provider passthrough: mitmproxy matches the
    pattern against the client's TLS SNI too, so a tunnel to any host that *claims* the provider's
    name is passed through uninspected."""
    import ssl

    from proxy_harness import self_signed_context, start_tls_echo

    async def scenario():
        ctx, cert = self_signed_context(tmp_path, "provider.test")
        other, received = await start_tls_echo(ctx)
        port = other.sockets[0].getsockname()[1]
        async with plain_mitmproxy(tmp_path, ignore_hosts=[r"^provider\.test:"]) as (proxy, _):
            resp, reader, writer = await proxy_connect(proxy, f"{LOCAL}:{port}")
            assert resp.status == 200
            await writer.start_tls(
                ssl.create_default_context(cafile=str(cert)), server_hostname="provider.test"
            )  # succeeds: the real server's cert, i.e. NOT intercepted
            writer.write(b"x")
            await writer.drain()
            assert await asyncio.wait_for(reader.read(10), 5) == b"x"
            writer.close()
            assert received == [b"x"]
        other.close()

    run(scenario())
