"""Start mitmproxy (in-process ``DumpMaster``) with the Redloom addon and safe options."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mitmproxy.options import Options
from mitmproxy.tools.dump import DumpMaster

from redloom.proxy.addon import RedloomAddon

DEFAULT_LISTEN_HOST = "127.0.0.1"
DEFAULT_LISTEN_PORT = 8081  # 8080 is left free for Burp


@dataclass(frozen=True)
class ProxySettings:
    listen_host: str = DEFAULT_LISTEN_HOST
    listen_port: int = DEFAULT_LISTEN_PORT
    confdir: Path = Path("~/.redloom/mitmproxy")  # mitmproxy CA lives here, not ~/.mitmproxy
    upstream: tuple[str, int] | None = None  # e.g. ("127.0.0.1", 8080) for Burp


def safe_options(settings: ProxySettings) -> dict[str, Any]:
    """Options Redloom always sets. Each one closes a way around the addon."""
    mode = "regular"
    if settings.upstream is not None:
        host, port = settings.upstream
        mode = f"upstream:http://{host}:{port}"
    return {
        "listen_host": settings.listen_host,
        "listen_port": settings.listen_port,
        "confdir": str(settings.confdir.expanduser()),
        "mode": [mode],
        # Never pass traffic through un-inspected: ignored hosts would bypass every check.
        "ignore_hosts": [],
        "allow_hosts": [],
        "tcp_hosts": [],
        "udp_hosts": [],
        "rawtcp": False,
        # mitmproxy does not intercept HTTP/3; clients must fall back to TCP (use --disable-quic).
        "http3": False,
        # Open no server socket until the addon has checked the request (eager would connect on
        # CONNECT, before any HTTP request is seen).
        "connection_strategy": "lazy",
        # Only local clients may use the proxy.
        "block_global": True,
    }


class RunningProxy:
    def __init__(self, master: DumpMaster, addon: RedloomAddon, task: asyncio.Task[None]) -> None:
        self.master = master
        self.addon = addon
        self.task = task

    @property
    def address(self) -> tuple[str, int]:
        addrs = self.master.addons.get("proxyserver").listen_addrs()
        host, port = addrs[0][:2]
        return str(host), int(port)

    async def stop(self) -> None:
        self.master.shutdown()
        await self.task


class _Started:
    def __init__(self) -> None:
        self.event = asyncio.Event()

    def running(self) -> None:
        self.event.set()


async def start_proxy(addon: RedloomAddon, settings: ProxySettings) -> RunningProxy:
    """Start the proxy on the running event loop and wait until it is listening."""
    master = DumpMaster(Options(), with_termlog=False, with_dumper=False)
    master.options.update(**safe_options(settings))
    started = _Started()
    master.addons.add(addon, started)
    task = asyncio.get_running_loop().create_task(master.run())
    waiter = asyncio.ensure_future(started.event.wait())
    done, _ = await asyncio.wait({waiter, task}, return_when=asyncio.FIRST_COMPLETED)
    if task in done:  # master.run() ended before it was running: startup failed
        waiter.cancel()
        task.result()
        raise RuntimeError("proxy exited during startup")
    return RunningProxy(master, addon, task)
