"""Local-only test plumbing for proxy tests: origin servers, a fake upstream proxy, a raw TCP
listener and a minimal HTTP client. Everything binds to 127.0.0.1 on ephemeral ports; nothing
leaves the machine."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from redloom.proxy.addon import RedloomAddon
from redloom.proxy.runner import ProxySettings, RunningProxy, start_proxy
from redloom.scope import Scope, load_scope

from conftest import scope_dict, write_scope

TODAY = date(2026, 12, 9)
LOCAL = "127.0.0.1"


@dataclass
class Seen:
    line: str
    headers: dict[str, str]  # lower-cased names; last value wins
    raw_headers: list[tuple[str, str]]
    body: bytes


Handler = Callable[[Seen], tuple[int, dict[str, str], bytes]]


def ok_handler(_: Seen) -> tuple[int, dict[str, str], bytes]:
    return 200, {}, b"ok"


@dataclass
class Origin:
    """Tiny HTTP/1.1 server that records every request it receives."""

    handler: Handler = ok_handler
    seen: list[Seen] = field(default_factory=list)
    connections: int = 0
    server: asyncio.base_events.Server | None = None

    @property
    def port(self) -> int:
        assert self.server is not None
        return int(self.server.sockets[0].getsockname()[1])

    @property
    def base(self) -> str:
        return f"http://{LOCAL}:{self.port}"

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        try:
            while True:
                try:
                    head = await reader.readuntil(b"\r\n\r\n")
                except (asyncio.IncompleteReadError, ConnectionError):
                    return
                lines = head.decode("latin-1").split("\r\n")
                raw = [tuple(x.split(":", 1)) for x in lines[1:] if ":" in x]
                raw_headers = [(k.strip(), v.strip()) for k, v in raw]
                headers = {k.lower(): v for k, v in raw_headers}
                length = int(headers.get("content-length", "0"))
                body = await reader.readexactly(length) if length else b""
                seen = Seen(lines[0], headers, raw_headers, body)
                self.seen.append(seen)
                status, extra, payload = self.handler(seen)
                out = [f"HTTP/1.1 {status} X", f"Content-Length: {len(payload)}"]
                out += [f"{k}: {v}" for k, v in extra.items()]
                writer.write(("\r\n".join(out) + "\r\n\r\n").encode() + payload)
                await writer.drain()
        finally:
            writer.close()

    async def start(self) -> Origin:
        self.server = await asyncio.start_server(self._serve, LOCAL, 0)
        return self

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()


@dataclass
class TcpListener:
    """Counts raw TCP connections; echoes bytes back. Used to prove no socket was opened."""

    connections: int = 0
    server: asyncio.base_events.Server | None = None

    @property
    def port(self) -> int:
        assert self.server is not None
        return int(self.server.sockets[0].getsockname()[1])

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        with contextlib.suppress(ConnectionError):
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        writer.close()

    async def start(self) -> TcpListener:
        self.server = await asyncio.start_server(self._serve, LOCAL, 0)
        return self

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes


async def _read_response(reader: asyncio.StreamReader) -> Response:
    head = await reader.readuntil(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    headers = {
        k.strip().lower(): v.strip() for k, v in (x.split(":", 1) for x in lines[1:] if ":" in x)
    }
    length = int(headers.get("content-length", "0"))
    body = await reader.readexactly(length) if length else b""
    return Response(status, headers, body)


async def proxy_request(
    proxy: tuple[str, int],
    method: str,
    url: str,
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
    body: bytes = b"",
    *,
    host_header: str | None = None,
    timeout: float = 10,
) -> Response:
    """Send one absolute-form request through an HTTP proxy and read the response."""
    authority = url.split("://", 1)[1].split("/", 1)[0]
    pairs = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
    lines = [f"{method} {url} HTTP/1.1", f"Host: {host_header or authority}"]
    lines += [f"{k}: {v}" for k, v in pairs]
    lines += [f"Content-Length: {len(body)}", "Connection: close"]
    reader, writer = await asyncio.open_connection(*proxy)
    try:
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
        await writer.drain()
        return await asyncio.wait_for(_read_response(reader), timeout)
    finally:
        writer.close()


async def proxy_connect(
    proxy: tuple[str, int], authority: str
) -> tuple[Response, asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(*proxy)
    writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
    lines = head.decode("latin-1").split("\r\n")
    headers = {
        k.strip().lower(): v.strip() for k, v in (x.split(":", 1) for x in lines[1:] if ":" in x)
    }
    status = int(lines[0].split(" ")[1])
    body = b""
    if status != 200 and (length := int(headers.get("content-length", "0"))):
        body = await reader.readexactly(length)
    return Response(status, headers, body), reader, writer


def make_scope(tmp_path: Path, in_scope: list[dict[str, Any]], **overrides: Any) -> Scope:
    data = scope_dict(**overrides)
    data["targets"]["in_scope"] = in_scope
    data["targets"].setdefault("out_of_scope", [])
    if "targets__out_of_scope" not in overrides:
        data["targets"]["out_of_scope"] = []
    return load_scope(write_scope(tmp_path, data), today=TODAY, env={})


AGENT = {"X-Redloom-Agent": "recon", "X-Redloom-Task": "t1"}


@contextlib.asynccontextmanager
async def redloom_proxy(
    tmp_path: Path, scope: Scope, *, upstream: tuple[str, int] | None = None, **kwargs: Any
) -> AsyncIterator[RunningProxy]:
    addon = RedloomAddon(scope, tmp_path / "runs" / "run1", upstream=upstream, **kwargs)
    settings = ProxySettings(listen_port=0, confdir=tmp_path / "mitm", upstream=upstream)
    proxy = await start_proxy(addon, settings)
    try:
        yield proxy
    finally:
        await proxy.stop()
        addon.store.close()


def self_signed_context(tmp_path: Path, hostname: str):
    """(server_ssl_context, cert_path) for a throwaway self-signed cert for ``hostname``."""
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{hostname}.pem"
    key_path = tmp_path / f"{hostname}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(cert_path, key_path)
    return ctx, cert_path


async def start_tls_echo(ssl_ctx) -> tuple[asyncio.Server, list[bytes]]:
    received: list[bytes] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(ConnectionError, OSError):
            while data := await reader.read(4096):
                received.append(data)
                writer.write(data)
                await writer.drain()
        writer.close()

    server = await asyncio.start_server(serve, LOCAL, 0, ssl=ssl_ctx)
    return server, received
