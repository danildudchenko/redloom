"""End-to-end tests of the Redloom proxy addon: a real mitmproxy instance, local origin servers.

Every test proves two things where it matters: what the client got back, and what actually
reached (or did not reach) the server side.
"""

from __future__ import annotations

import asyncio
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from redloom.killswitch import write_kill_file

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


def run(coro):
    return asyncio.run(coro)


def rows(proxy, where="1=1", params=()):
    return proxy.addon.store.rows(where, params)


# --------------------------------------------------------------------------- scope


def test_in_scope_request_passes_tags_are_stripped_and_recorded(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            headers = [
                ("X-Redloom-Agent", "recon"),
                ("X-Redloom-Task", "t-42"),
                ("x-redloom-run", "run1"),
                ("X-REDLOOM-Debug", "anything"),  # any x-redloom-* header is stripped
                ("X-Other", "kept"),
            ]
            resp = await proxy_request(proxy.address, "GET", f"{origin.base}/a?b=1", headers)
            assert resp.status == 200 and resp.body == b"ok"
            assert len(origin.seen) == 1
            seen = origin.seen[0]
            assert not [k for k in seen.headers if k.startswith("x-redloom")]
            assert seen.headers["x-other"] == "kept"
            (row,) = rows(proxy)
            assert (row["agent"], row["task"], row["status"], row["blocked"]) == (
                "recon",
                "t-42",
                200,
                0,
            )
            assert row["url"].endswith("/a?b=1")
            assert row["response_body"] == b"ok"
        await origin.stop()

    run(scenario())


def test_out_of_scope_request_is_blocked_logged_and_never_sent(tmp_path: Path):
    async def scenario():
        allowed, other = await Origin().start(), await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{allowed.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(proxy.address, "GET", f"{other.base}/secret", AGENT)
            assert resp.status == 403
            assert resp.headers["x-redloom-blocked"] == "out-of-scope"
            assert other.connections == 0 and not other.seen
            (row,) = rows(proxy)
            assert row["blocked"] == 1 and row["block_category"] == "out-of-scope"
            assert row["agent"] == "recon"
        await allowed.stop()
        await other.stop()

    run(scenario())


def test_out_of_scope_path_entry_blocks_only_that_path(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            targets__out_of_scope=[{"url": f"{origin.base}/admin/"}],
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            for path in ("/admin/x", "/ADMIN/x", "/public/../admin/x", "/admin%2fx"):
                resp = await proxy_request(proxy.address, "GET", f"{origin.base}{path}", AGENT)
                assert resp.status == 403, path
            assert (
                await proxy_request(proxy.address, "GET", f"{origin.base}/ok", AGENT)
            ).status == 200
            assert [s.line for s in origin.seen] == ["GET /ok HTTP/1.1"]

    run(scenario())


def test_host_header_must_be_in_scope_too(tmp_path: Path):
    """Destination in scope but Host names another vhost on the same server: blocked."""

    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(
                proxy.address, "GET", f"{origin.base}/", AGENT, host_header="other-client.test"
            )
            assert resp.status == 403
            assert b"Host header" in resp.body
            assert not origin.seen

    run(scenario())


def test_connect_to_out_of_scope_host_opens_no_socket(tmp_path: Path):
    async def scenario():
        allowed, target = await Origin().start(), await TcpListener().start()
        scope = make_scope(tmp_path, [{"url": f"{allowed.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp, _, writer = await proxy_connect(proxy.address, f"{LOCAL}:{target.port}")
            writer.close()
            assert resp.status == 403
            assert resp.headers["x-redloom-blocked"] == "out-of-scope"
            await asyncio.sleep(0.2)
            assert target.connections == 0
            assert rows(proxy, "kind = 'connect' AND blocked = 1")

    run(scenario())


def test_redirect_to_out_of_scope_host_blocked_by_proxy(tmp_path: Path):
    """A real redirect-following client: hop 1 allowed, hop 2 (out of scope) gets the proxy's 403
    and the out-of-scope server is never contacted. Replaces the PENDING test from feat/scope."""

    async def scenario():
        evil = await Origin().start()
        origin = await Origin(handler=lambda s: (302, {"Location": f"{evil.base}/x"}, b"")).start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            host, port = proxy.address
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://{host}:{port}"})
            )
            req = urllib.request.Request(f"{origin.base}/login", headers=AGENT)  # noqa: S310

            def fetch():
                with pytest.raises(urllib.error.HTTPError) as info:
                    opener.open(req, timeout=10)
                return info.value

            err = await asyncio.get_running_loop().run_in_executor(None, fetch)
            assert err.code == 403 and err.headers["X-Redloom-Blocked"] == "out-of-scope"
            assert len(origin.seen) == 1 and evil.connections == 0
            blocked = rows(proxy, "blocked = 1")
            assert [r["url"] for r in blocked] == [f"{evil.base}/x"]

    run(scenario())


# --------------------------------------------------------------------------- DNS


def test_hostname_resolving_to_private_ip_is_blocked_rebinding_guard(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"http://app.test:{origin.port}/"}])

        async def resolver(host, port):
            return [LOCAL]  # in-scope name now points at loopback

        async with redloom_proxy(tmp_path, scope, resolver=resolver) as proxy:
            resp = await proxy_request(
                proxy.address, "GET", f"http://app.test:{origin.port}/", AGENT
            )
            assert resp.status == 502  # mitmproxy reports the refused server connection
            assert b"DNS rebinding" in resp.body
            assert origin.connections == 0
            (row,) = rows(proxy, "kind = 'server_connect'")
            assert row["blocked"] == 1

    run(scenario())


def test_hostname_pinned_to_checked_ip_when_ip_is_in_scope(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"http://app.test:{origin.port}/"}, {"cidr": "127.0.0.1/32"}],
        )
        calls = []

        async def resolver(host, port):
            calls.append(host)
            return ["10.99.0.1", LOCAL]  # first answer not covered -> skipped, second pinned

        async with redloom_proxy(tmp_path, scope, resolver=resolver) as proxy:
            resp = await proxy_request(
                proxy.address, "GET", f"http://app.test:{origin.port}/", AGENT
            )
            assert resp.status == 200
            assert calls == ["app.test"]
            assert origin.seen[0].headers["host"] == f"app.test:{origin.port}"

    run(scenario())


def test_hostname_resolving_into_out_of_scope_cidr_is_blocked(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"http://app.test:{origin.port}/"}, {"cidr": "127.0.0.0/24"}],
            targets__out_of_scope=[{"cidr": "127.0.0.1/32"}],
        )

        async def resolver(host, port):
            return [LOCAL]

        async with redloom_proxy(tmp_path, scope, resolver=resolver) as proxy:
            resp = await proxy_request(
                proxy.address, "GET", f"http://app.test:{origin.port}/", AGENT
            )
            assert resp.status == 502
            assert origin.connections == 0

    run(scenario())


# --------------------------------------------------------------------------- tags


@pytest.mark.parametrize(
    ("headers", "category"),
    [
        ({}, "untagged"),
        ({"X-Redloom-Agent": "bad agent!"}, "bad-tag"),
        ({"X-Redloom-Agent": "recon", "X-Redloom-Run": "other-run"}, "bad-tag"),
    ],
)
def test_tag_problems_block(tmp_path: Path, headers, category):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(proxy.address, "GET", f"{origin.base}/", headers)
            assert resp.headers["x-redloom-blocked"] == category
            assert not origin.seen

    run(scenario())


def test_untagged_allowed_as_operator_when_enabled(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope, allow_untagged=True) as proxy:
            assert (await proxy_request(proxy.address, "GET", f"{origin.base}/")).status == 200
            assert rows(proxy)[0]["agent"] == "operator"

    run(scenario())


# --------------------------------------------------------------------------- kill switch


def test_kill_file_blocks_requests_and_connects_within_one_second(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            assert (
                await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            ).status == 200
            write_kill_file(tmp_path / "runs" / "run1", "test", "test")
            started = time.monotonic()
            resp = await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            assert resp.status == 503 and resp.headers["x-redloom-blocked"] == "kill-switch"
            assert time.monotonic() - started < 1.0
            connect, _, writer = await proxy_connect(proxy.address, f"{LOCAL}:{origin.port}")
            writer.close()
            assert connect.status == 503
            assert len(origin.seen) == 1
            await asyncio.sleep(0.5)  # watcher poll interval is 0.2 s
            assert proxy.addon.store.events("kill")

    run(scenario())


def test_kill_switch_denies_held_approvals(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            rules__approval={"require_for": {"methods": ["PUT"]}},
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            held = asyncio.ensure_future(
                proxy_request(proxy.address, "PUT", f"{origin.base}/x", AGENT, b"{}")
            )
            while not proxy.addon.gate.pending():
                await asyncio.sleep(0.02)
            write_kill_file(tmp_path / "runs" / "run1", "test", "test")
            resp = await asyncio.wait_for(held, 2)
            assert resp.status == 403 and resp.headers["x-redloom-blocked"] == "approval-killed"
            assert not origin.seen

    run(scenario())


# --------------------------------------------------------------------------- policy


def test_forbidden_rule_blocks_even_path_variants(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            rules__forbidden=[{"methods": ["DELETE"], "paths": ["/api/Users/*"]}],
            rules__approval={"mode": "allow"},
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            for path in ("/api/Users/1", "/API/users/1", "/api/x/../Users/1", "/api//Users/1"):
                resp = await proxy_request(proxy.address, "DELETE", f"{origin.base}{path}", AGENT)
                assert resp.headers.get("x-redloom-blocked") == "forbidden", path
            ok = await proxy_request(proxy.address, "GET", f"{origin.base}/api/Users/1", AGENT)
            assert ok.status == 200
            assert [s.line.split()[0] for s in origin.seen] == ["GET"]

    run(scenario())


@pytest.mark.parametrize(
    ("decision", "expected_status", "reaches_origin"),
    [(True, 200, True), (False, 403, False)],
)
def test_approval_holds_request_until_operator_decides(
    tmp_path: Path, decision, expected_status, reaches_origin
):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            rules__approval={"require_for": {"methods": ["PUT"]}},
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            held = asyncio.ensure_future(
                proxy_request(proxy.address, "PUT", f"{origin.base}/x", AGENT, b"{}")
            )
            while not proxy.addon.gate.pending():
                await asyncio.sleep(0.02)
            await asyncio.sleep(0.3)
            assert not origin.seen  # held: nothing sent yet
            (pending,) = proxy.addon.gate.pending()
            assert pending.method == "PUT" and pending.agent == "recon"
            assert proxy.addon.gate.decide(pending.id, decision)
            resp = await asyncio.wait_for(held, 5)
            assert resp.status == expected_status
            assert bool(origin.seen) is reaches_origin
            (event,) = proxy.addon.store.events("approval")
            assert event["verdict"] == ("approved" if decision else "denied")

    run(scenario())


def test_approval_timeout_blocks(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            rules__approval={"timeout_seconds": 1, "require_for": {"paths": ["/danger*"]}},
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(proxy.address, "GET", f"{origin.base}/danger/x", AGENT)
            assert resp.headers["x-redloom-blocked"] == "approval-timeout"
            assert not origin.seen

    run(scenario())


def test_approval_mode_block_refuses_without_asking(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            rules__approval={"mode": "block", "require_for": {"max_body_bytes": 4}},
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(proxy.address, "POST", f"{origin.base}/", AGENT, b"12345")
            assert resp.headers["x-redloom-blocked"] == "approval-required"
            small = await proxy_request(proxy.address, "POST", f"{origin.base}/", AGENT, b"1234")
            assert small.status == 200

    run(scenario())


# --------------------------------------------------------------------------- governor


def test_request_budget_is_enforced(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}], rules__request_budget=2)
        async with redloom_proxy(tmp_path, scope) as proxy:
            statuses = [
                (await proxy_request(proxy.address, "GET", f"{origin.base}/{i}", AGENT)).status
                for i in range(3)
            ]
            assert statuses == [200, 200, 429]
            assert len(origin.seen) == 2

    run(scenario())


def test_rate_limit_paces_requests(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            rules__rate_limit={"requests_per_second": 5, "burst": 1, "max_concurrency": 4},
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            started = time.monotonic()
            await asyncio.gather(
                *(
                    proxy_request(proxy.address, "GET", f"{origin.base}/{i}", AGENT)
                    for i in range(4)
                )
            )
            assert time.monotonic() - started >= 0.55  # 1 immediate + 3 x 0.2 s
            assert len(origin.seen) == 4

    run(scenario())


def test_429_from_target_records_backoff(tmp_path: Path):
    async def scenario():
        origin = await Origin(handler=lambda s: (429, {}, b"slow down")).start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            assert (
                await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            ).status == 429
            (event,) = proxy.addon.store.events("backoff")
            assert event["status"] == 429 and event["seconds"] == 1.0

    run(scenario())


# --------------------------------------------------------------------------- identification


def test_identification_header_and_user_agent_suffix(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            identification={
                "user_agent_suffix": "redloom (ref TEST-1)",
                "header": {"name": "X-Pentest-Ref", "value": "TEST-1"},
            },
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            headers = {**AGENT, "User-Agent": "agent/1.0"}
            await proxy_request(proxy.address, "GET", f"{origin.base}/", headers)
            seen = origin.seen[0].headers
            assert seen["user-agent"] == "agent/1.0 redloom (ref TEST-1)"
            assert seen["x-pentest-ref"] == "TEST-1"

    run(scenario())


# --------------------------------------------------------------------------- raw TCP


def test_raw_tcp_in_tunnel_to_in_scope_host_is_refused(tmp_path: Path):
    async def scenario():
        target = await TcpListener().start()
        scope = make_scope(tmp_path, [{"url": f"http://{LOCAL}:{target.port}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp, reader, writer = await proxy_connect(proxy.address, f"{LOCAL}:{target.port}")
            assert resp.status == 200  # in scope: tunnel accepted
            writer.write(b"\x00\x01not http at all\r\n\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(4096), 5)
            writer.close()
            # rawtcp is off, so mitmproxy parses the bytes as HTTP and refuses them itself;
            # with lazy connections the target never even gets a socket.
            assert data.startswith(b"HTTP/1.1 400")
            assert target.connections == 0

    run(scenario())
