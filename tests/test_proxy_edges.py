"""Proxy edge cases: WebSocket upgrades, body size caps, LLM provider passthrough."""

from __future__ import annotations

import asyncio
import ssl
from pathlib import Path

import pytest

from redloom.proxy.addon import RedloomAddon

from proxy_harness import (
    AGENT,
    LOCAL,
    Origin,
    make_scope,
    proxy_connect,
    proxy_request,
    redloom_proxy,
    self_signed_context,
    start_tls_echo,
)

WS_HEADERS = {
    **AGENT,
    "Upgrade": "websocket",
    "Connection": "Upgrade",
    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
    "Sec-WebSocket-Version": "13",
}


def run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------------------- WebSocket


def test_websocket_upgrade_is_scope_checked(tmp_path: Path):
    async def scenario():
        origin = await Origin(handler=lambda s: (400, {}, b"no ws here")).start()
        evil = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            blocked = await proxy_request(proxy.address, "GET", f"{evil.base}/ws", WS_HEADERS)
            assert blocked.status == 403
            assert blocked.headers["x-redloom-blocked"] == "out-of-scope"
            assert evil.connections == 0
            allowed = await proxy_request(proxy.address, "GET", f"{origin.base}/ws", WS_HEADERS)
            assert allowed.status == 400  # reached the in-scope server, which declined
            assert origin.seen[0].headers["upgrade"] == "websocket"
            rows = proxy.addon.store.rows("url LIKE '%/ws'")
            assert [r["blocked"] for r in rows] == [1, 0]

    run(scenario())


def test_websocket_upgrade_to_out_of_scope_path_blocked(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            targets__out_of_scope=[{"url": f"{origin.base}/socket.io/"}],
        )
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(
                proxy.address, "GET", f"{origin.base}/socket.io/?EIO=4", WS_HEADERS
            )
            assert resp.status == 403 and not origin.seen

    run(scenario())


# --------------------------------------------------------------------------- body caps


def test_large_bodies_truncated_in_flows_db_with_original_size(tmp_path: Path, monkeypatch):
    import redloom.proxy.store as store_mod

    monkeypatch.setattr(store_mod, "MAX_BODY_BYTES", 1000)

    async def scenario():
        origin = await Origin(handler=lambda s: (200, {}, b"R" * 5000)).start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(proxy.address, "POST", f"{origin.base}/", AGENT, b"Q" * 3000)
            assert resp.status == 200 and len(resp.body) == 5000  # client gets it all
            assert len(origin.seen[0].body) == 3000  # target gets it all
            (row,) = proxy.addon.store.rows()
            assert row["truncated"] == 1
            assert (len(row["request_body"]), row["request_size"]) == (1000, 3000)
            assert (len(row["response_body"]), row["response_size"]) == (1000, 5000)

    run(scenario())


# --------------------------------------------------------------------------- LLM provider


def test_provider_tls_is_passed_through_and_recorded_as_metadata_only(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        ctx, cert = self_signed_context(tmp_path, "provider.test")
        provider, received = await start_tls_echo(ctx)
        pport = provider.sockets[0].getsockname()[1]
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(
            tmp_path, scope, allow_untagged=False, provider_hosts=[(LOCAL, pport)]
        ) as proxy:
            resp, reader, writer = await proxy_connect(proxy.address, f"{LOCAL}:{pport}")
            assert resp.status == 200
            client_ctx = ssl.create_default_context(cafile=str(cert))  # trusts ONLY the provider
            await writer.start_tls(client_ctx, server_hostname="provider.test")
            # synthetic prompt and key, not real values
            secret = b'{"prompt": "secret prompt", "api_key": "sk-ant-should-not-be-logged"}'
            writer.write(secret)
            await writer.drain()
            assert await asyncio.wait_for(reader.read(4096), 5) == secret
            writer.close()
            assert received == [secret]  # reached the provider untouched (not decrypted)
            await asyncio.sleep(0.1)
            rows = proxy.addon.store.rows()
            assert [r["kind"] for r in rows] == ["provider"]
            row = rows[0]
            assert (row["host"], row["port"]) == (LOCAL, pport)
            for column in ("request_headers", "request_body", "response_headers", "response_body"):
                assert row[column] is None
            db_bytes = (proxy.addon.run_dir / "flows.db").read_bytes()
            assert b"secret prompt" not in db_bytes and b"sk-ant-should" not in db_bytes
        provider.close()

    run(scenario())


def test_provider_sni_on_a_target_tunnel_does_not_bypass_inspection(tmp_path: Path):
    """mitmproxy's ignore_hosts would also match the client's SNI. Redloom decides passthrough on
    the tunnel destination only: a target tunnel claiming the provider's SNI is intercepted."""

    async def scenario():
        ctx, cert = self_signed_context(tmp_path, "provider.test")
        provider, _ = await start_tls_echo(ctx)
        target, target_received = await start_tls_echo(ctx)
        pport = provider.sockets[0].getsockname()[1]
        tport = target.sockets[0].getsockname()[1]
        scope = make_scope(tmp_path, [{"url": f"https://{LOCAL}:{tport}/"}])
        async with redloom_proxy(tmp_path, scope, provider_hosts=[(LOCAL, pport)]) as proxy:
            resp, _, writer = await proxy_connect(proxy.address, f"{LOCAL}:{tport}")
            assert resp.status == 200
            client_ctx = ssl.create_default_context(cafile=str(cert))
            with pytest.raises(ssl.SSLCertVerificationError):
                # mitmproxy presents its own cert: the tunnel is being inspected, not passed through
                await writer.start_tls(client_ctx, server_hostname="provider.test")
            writer.close()
            assert target_received == []
            assert not proxy.addon.store.rows("kind = 'provider'")
        provider.close()
        target.close()

    run(scenario())


def test_plain_http_to_provider_host_is_not_allowed(tmp_path: Path):
    async def scenario():
        origin, provider = await Origin().start(), await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with redloom_proxy(tmp_path, scope, provider_hosts=[(LOCAL, provider.port)]) as proxy:
            resp = await proxy_request(proxy.address, "GET", f"{provider.base}/v1/messages", AGENT)
            assert resp.status == 403 and provider.connections == 0

    run(scenario())


def test_provider_host_inside_target_scope_is_refused(tmp_path: Path, scope):
    with pytest.raises(ValueError, match="must not be in the target scope"):
        RedloomAddon(scope, tmp_path / "run", provider_hosts=[("allowed.test", 443)])
