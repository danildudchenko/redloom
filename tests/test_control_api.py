"""Control API: loopback-only bind, token auth, browser/DNS-rebinding defences, endpoints."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from redloom.killswitch import KILL_FILENAME, write_kill_file
from redloom.proxy.control import TOKEN_FILENAME, ControlApi, ControlApiError, write_token

from proxy_harness import AGENT, LOCAL, Origin, make_scope, proxy_request, redloom_proxy


def run(coro):
    return asyncio.run(coro)


async def api_call(api, method, path, *, token=None, host=None, headers=(), body=b""):
    reader, writer = await asyncio.open_connection(LOCAL, api.port)
    lines = [f"{method} {path} HTTP/1.1"]
    if host is not False:
        lines.append(f"Host: {host or f'127.0.0.1:{api.port}'}")
    if token is not None:
        lines.append(f"Authorization: Bearer {token}")
    lines += [f"{k}: {v}" for k, v in headers]
    lines.append(f"Content-Length: {len(body)}")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
    await writer.drain()
    raw = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    head, _, payload = raw.partition(b"\r\n\r\n")
    head_lines = head.decode().split("\r\n")
    status = int(head_lines[0].split()[1])
    resp_headers = {
        k.strip().lower(): v.strip() for k, v in (x.split(":", 1) for x in head_lines[1:])
    }
    return status, resp_headers, json.loads(payload or b"{}")


@contextlib.asynccontextmanager
async def proxy_and_api(tmp_path: Path, scope):
    async with redloom_proxy(tmp_path, scope) as proxy:
        api = await ControlApi(proxy.addon).start()
        try:
            yield proxy, api
        finally:
            await api.stop()


# --------------------------------------------------------------------------- bind


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "10.0.0.1", "localhost", ""])
def test_non_loopback_bind_is_refused(tmp_path: Path, scope, host):
    from redloom.proxy.addon import RedloomAddon

    addon = RedloomAddon(scope, tmp_path / "run")
    with pytest.raises(ControlApiError):
        ControlApi(addon, host=host)
    addon.store.close()


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "::1"])
def test_loopback_bind_is_accepted(tmp_path: Path, scope, host):
    from redloom.proxy.addon import RedloomAddon

    addon = RedloomAddon(scope, tmp_path / "run")
    ControlApi(addon, host=host)
    addon.store.close()


# --------------------------------------------------------------------------- token


def test_token_file_is_user_only(tmp_path: Path):
    token = write_token(tmp_path)
    path = tmp_path / TOKEN_FILENAME
    assert path.read_text() == token and len(token) >= 40
    if sys.platform == "win32":
        out = subprocess.run(
            ["icacls", str(path)], check=True, capture_output=True, text=True
        ).stdout
        grants = [line for line in out.splitlines()[:-2] if ":(" in line]
        user = os.environ["USERNAME"].lower()
        assert grants, out
        assert all(user in line.lower() for line in grants), out  # nobody else
        assert "(I)" not in out  # no inherited entries
    else:
        assert path.stat().st_mode & 0o777 == 0o600
    assert write_token(tmp_path) != token  # a new token per start


def test_auth_missing_wrong_and_other_run_tokens_rejected(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        other_run_token = write_token(tmp_path / "runs" / "other-run")
        async with proxy_and_api(tmp_path, scope) as (_, api):
            for token in (None, "", "wrong", api.token[:-1], api.token + "x", other_run_token):
                status, _, body = await api_call(api, "GET", "/status", token=token)
                assert status == 401, token
                assert "run_id" not in body
            status, _, body = await api_call(api, "GET", "/status", token=api.token)
            assert status == 200 and body["run_id"] == "run1"

    run(scenario())


# --------------------------------------------------------------------------- browser defences


def test_host_header_must_name_the_loopback_api(tmp_path: Path):
    """DNS rebinding: a page on attacker.test resolving to 127.0.0.1 sends Host: attacker.test."""

    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with proxy_and_api(tmp_path, scope) as (_, api):
            bad_hosts = [
                "attacker.test",
                f"attacker.test:{api.port}",
                "127.0.0.1",  # no port
                f"127.0.0.1:{api.port + 1}",
                f"127.0.0.1.attacker.test:{api.port}",
            ]
            for host in bad_hosts:
                status, _, _ = await api_call(api, "GET", "/status", token=api.token, host=host)
                assert status == 421, host
            status, _, _ = await api_call(api, "GET", "/status", token=api.token, host=False)
            assert status == 421  # missing Host
            dup = [("Host", f"127.0.0.1:{api.port}")]
            status, _, _ = await api_call(api, "GET", "/status", token=api.token, headers=dup)
            assert status == 421  # two Host headers
            for host in (f"127.0.0.1:{api.port}", f"localhost:{api.port}", f"LOCALHOST:{api.port}"):
                status, _, _ = await api_call(api, "GET", "/status", token=api.token, host=host)
                assert status == 200, host

    run(scenario())


def test_any_origin_header_is_refused_and_no_cors_headers(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with proxy_and_api(tmp_path, scope) as (_, api):
            for value in ("https://attacker.test", "null", f"http://127.0.0.1:{api.port}"):
                status, headers, _ = await api_call(
                    api, "POST", "/kill", token=api.token, headers=[("Origin", value)]
                )
                assert status == 403, value
                assert not [h for h in headers if h.startswith("access-control-")]
            assert not (api.addon.run_dir / KILL_FILENAME).exists()
            preflight = [
                ("Origin", "https://attacker.test"),
                ("Access-Control-Request-Method", "POST"),
            ]
            status, headers, _ = await api_call(api, "OPTIONS", "/kill", headers=preflight)
            assert status == 403
            assert not [h for h in headers if h.startswith("access-control-")]
            status, headers, _ = await api_call(api, "GET", "/status", token=api.token)
            assert status == 200
            assert not [h for h in headers if h.startswith("access-control-")]
            assert headers["cache-control"] == "no-store"

    run(scenario())


# --------------------------------------------------------------------------- endpoints


@pytest.mark.parametrize(("action", "expected", "reaches"), [("approve", 200, 1), ("deny", 403, 0)])
def test_approve_and_deny_held_requests(tmp_path: Path, action, expected, reaches):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(
            tmp_path,
            [{"url": f"{origin.base}/"}],
            rules__approval={"require_for": {"methods": ["PUT"]}},
        )
        async with proxy_and_api(tmp_path, scope) as (proxy, api):
            held = asyncio.ensure_future(
                proxy_request(proxy.address, "PUT", f"{origin.base}/x", AGENT, b"{}")
            )
            while not proxy.addon.gate.pending():
                await asyncio.sleep(0.02)
            status, _, body = await api_call(api, "GET", "/approvals", token=api.token)
            (item,) = body["pending"]
            assert item["method"] == "PUT" and item["agent"] == "recon"
            status, _, _ = await api_call(
                api, "POST", f"/approvals/{item['id']}/{action}", token=api.token
            )
            assert status == 200
            resp = await asyncio.wait_for(held, 5)
            assert resp.status == expected and len(origin.seen) == reaches
            status, _, _ = await api_call(
                api, "POST", f"/approvals/{item['id']}/approve", token=api.token
            )
            assert status == 404  # already decided
            status, _, _ = await api_call(api, "GET", "/approvals/1/approve", token=api.token)
            assert status == 405

    run(scenario())


def test_kill_via_api_matches_cli_kill(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with proxy_and_api(tmp_path, scope) as (proxy, api):
            assert (
                await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            ).status == 200
            status, _, body = await api_call(
                api, "POST", "/kill", token=api.token, body=b'{"reason": "client called"}'
            )
            assert status == 200 and body["killed"] is True
            resp = await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            assert resp.status == 503 and resp.headers["x-redloom-blocked"] == "kill-switch"
            status, _, body = await api_call(api, "GET", "/status", token=api.token)
            assert body["kill_switch"]["active"] is True
            assert body["kill_switch"]["info"]["reason"] == "client called"
            api_file = json.loads((proxy.addon.run_dir / KILL_FILENAME).read_text())
        cli_dir = tmp_path / "cli-run"
        cli_file = json.loads((write_kill_file(cli_dir, "x", source="cli")).read_text())
        assert set(api_file) == set(cli_file)  # same KILL file format and mechanism
        assert api_file["source"] == "api" and api_file["reason"] == "client called"

    run(scenario())


def test_status_endpoint_contents(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}], rules__request_budget=50)
        async with proxy_and_api(tmp_path, scope) as (proxy, api):
            await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            await proxy_request(proxy.address, "GET", "http://127.0.0.1:1/", AGENT)
            status, _, body = await api_call(api, "GET", "/status", token=api.token)
            assert status == 200
            assert body["budget"] == {"limit": 50, "sent": 1}
            assert body["flows"] == {"total": 2, "blocked": 1}
            assert body["kill_switch"]["active"] is False
            assert body["pending_approvals"] == 0
            info = json.loads((proxy.addon.run_dir / "api.json").read_text())
            assert info["url"] == f"http://127.0.0.1:{api.port}"
            assert api.token not in json.dumps(info)  # api.json never holds the token

    run(scenario())


def test_malformed_and_oversized_requests(tmp_path: Path):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with proxy_and_api(tmp_path, scope) as (_, api):
            status, _, _ = await api_call(
                api, "POST", "/kill", token=api.token, headers=[("Content-Length", "999999")]
            )
            assert status in (400, 413)
            status, _, _ = await api_call(api, "GET", "/nope", token=api.token)
            assert status == 404
            reader, writer = await asyncio.open_connection(LOCAL, api.port)
            writer.write(b"garbage\r\n\r\n")
            await writer.drain()
            assert b" 400 " in await asyncio.wait_for(reader.read(), 5)
            writer.close()
            assert not (api.addon.run_dir / KILL_FILENAME).exists()

    run(scenario())
