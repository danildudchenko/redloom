"""Command-line entry point: ``redloom``."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from redloom import __version__
from redloom.config import ConfigError, Settings, load_settings
from redloom.killswitch import write_kill_file
from redloom.logs import setup_logging
from redloom.scope import Scope, ScopeError, load_scope

log = logging.getLogger("redloom.cli")

EXIT_OK = 0
EXIT_BLOCKED = 1  # `scope check`: the URL is not allowed
EXIT_USAGE = 2
EXIT_CONFIG = 3
EXIT_SCOPE_INVALID = 4
EXIT_NOT_IMPLEMENTED = 5


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redloom",
        description=(
            "Self-hosted multi-agent assistant for AUTHORIZED web app and API "
            "penetration testing. Use only against targets you are authorized to test."
        ),
    )
    parser.add_argument("--version", action="version", version=f"redloom {__version__}")
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="path to redloom.toml (default: ./redloom.toml if present)",
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    cfg = sub.add_parser("config", help="show the effective configuration")
    cfg.add_argument("--json", action="store_true", help="print as JSON")

    scope = sub.add_parser("scope", help="validate a scope file or check URLs against it")
    scope_sub = scope.add_subparsers(dest="scope_command", metavar="<scope-command>")
    validate = scope_sub.add_parser("validate", help="validate a scope file")
    validate.add_argument("scope_file", type=Path)
    validate.add_argument("-v", "--verbose", action="store_true", help="show scope file warnings")
    check = scope_sub.add_parser("check", help="check whether a URL is in scope")
    check.add_argument("scope_file", type=Path)
    check.add_argument("url")
    check.add_argument("-v", "--verbose", action="store_true", help="show scope file warnings")
    check.add_argument(
        "--resolved-ip",
        default=None,
        help="also check as if the host resolved to this IP (no DNS lookup is made)",
    )

    run = sub.add_parser("run", help="start a run against the target in the scope file")
    run.add_argument("--scope", type=Path, required=True, help="scope file (required)")

    proxy = sub.add_parser(
        "proxy", help="run the scope-enforcing interception proxy on its own (no agents)"
    )
    proxy.add_argument("--scope", type=Path, required=True, help="scope file (required)")
    proxy.add_argument("--run-id", default=None, help="run id (default: proxy-<timestamp>)")
    proxy.add_argument("--port", type=int, default=8081, help="listen port on 127.0.0.1")
    proxy.add_argument(
        "--upstream", default=None, metavar="HOST:PORT", help="chain into Burp, e.g. 127.0.0.1:8080"
    )
    proxy.add_argument(
        "--provider-host",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="LLM provider endpoint to pass through without decryption (metadata-only log); "
        "repeatable, e.g. api.anthropic.com:443",
    )
    proxy.add_argument(
        "--api-port", type=int, default=0, help="control API port on 127.0.0.1 (default: random)"
    )
    proxy.add_argument(
        "--allow-untagged",
        action="store_true",
        help="allow requests without X-Redloom-Agent (e.g. your browser); recorded as 'operator'",
    )

    kill = sub.add_parser("kill", help="trigger the kill switch of a run")
    target = kill.add_mutually_exclusive_group(required=True)
    target.add_argument("run_id", nargs="?", help="run id (directory name under runs_dir)")
    target.add_argument("--run-dir", type=Path, help="path to the run directory")
    kill.add_argument("--reason", default="operator kill from CLI")
    return parser


def _cmd_config(settings: Settings, as_json: bool) -> int:
    data = settings.model_dump(mode="json")
    if as_json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        for section, value in data.items():
            if isinstance(value, dict):
                for key, item in value.items():
                    print(f"{section}.{key} = {item!r}")
            else:
                print(f"{section} = {value!r}")
    return EXIT_OK


def _load_scope_or_report(path: Path, *, show_warnings: bool = True) -> Scope | None:
    try:
        scope = load_scope(path)
    except ScopeError as exc:
        print(f"INVALID  {exc.path}", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return None
    if show_warnings:
        for warning in scope.warnings:
            print(f"warning: {warning}", file=sys.stderr)
    return scope


def _startup_warnings(scope: Scope) -> None:
    """Loud warnings for settings that weaken protection; printed when traffic can flow."""
    if not scope.data.rules.dns.block_private_resolution:
        print(
            "WARNING: rules.dns.block_private_resolution is false: in-scope hostnames may "
            "resolve to private, loopback or link-local addresses (no DNS rebinding guard).",
            file=sys.stderr,
        )


def _cmd_scope_validate(path: Path, verbose: bool = False) -> int:
    scope = _load_scope_or_report(path, show_warnings=verbose)
    if scope is None:
        return EXIT_SCOPE_INVALID
    eng = scope.data.engagement
    print(f"VALID    {scope.path}")
    print(f"  engagement:   {eng.name} ({eng.environment})")
    print(
        f"  authorized:   {eng.authorization.reference} by {eng.authorization.authorized_by}, "
        f"{eng.authorization.valid_from} .. {eng.authorization.valid_until}"
    )
    print(f"  in scope:     {len(scope.in_scope_rules)} entries")
    for rule in scope.in_scope_rules:
        print(f"    - {rule.label}")
    print(f"  out of scope: {len(scope.out_of_scope_rules)} entries")
    for rule in scope.out_of_scope_rules:
        print(f"    - {rule.label}")
    approval = scope.data.rules.approval
    methods = ", ".join(scope.approval_methods) or "none"
    print(f"  approval:     mode={approval.mode}, methods needing approval: {methods}")
    return EXIT_OK


def _cmd_scope_check(path: Path, url: str, resolved_ip: str | None, verbose: bool = False) -> int:
    scope = _load_scope_or_report(path, show_warnings=verbose)
    if scope is None:
        return EXIT_SCOPE_INVALID
    if resolved_ip is None:
        decision = scope.matcher.check(url)
    else:
        decision = scope.matcher.check_resolved(url, resolved_ip)
    print(f"{decision.verdict}  {decision.url}")
    print(f"  {'rule' if decision.allowed else 'reason'}: {decision.reason}")
    return EXIT_OK if decision.allowed else EXIT_BLOCKED


def _cmd_run(scope_path: Path) -> int:
    scope = _load_scope_or_report(scope_path)
    if scope is None:
        print("redloom: refusing to run without a valid scope file", file=sys.stderr)
        return EXIT_SCOPE_INVALID
    _startup_warnings(scope)
    print(f"scope OK: {scope.data.engagement.name}")
    print("redloom: the agent engine is not implemented yet (roadmap M6)", file=sys.stderr)
    return EXIT_NOT_IMPLEMENTED


def _parse_upstream(text: str) -> tuple[str, int] | None:
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        return None
    return host.strip("[]"), int(port)


def _cmd_proxy(settings: Settings, args: argparse.Namespace) -> int:
    scope = _load_scope_or_report(args.scope)
    if scope is None:
        print("redloom: refusing to start the proxy without a valid scope file", file=sys.stderr)
        return EXIT_SCOPE_INVALID
    _startup_warnings(scope)
    providers = []
    for item in args.provider_host:
        if (parsed := _parse_upstream(item)) is None:
            print(f"redloom: --provider-host must be HOST:PORT, got {item!r}", file=sys.stderr)
            return EXIT_USAGE
        providers.append(parsed)
    upstream = None
    if args.upstream is not None and (upstream := _parse_upstream(args.upstream)) is None:
        print(f"redloom: --upstream must be HOST:PORT, got {args.upstream!r}", file=sys.stderr)
        return EXIT_USAGE
    run_id = args.run_id or time.strftime("proxy-%Y%m%d-%H%M%S")
    if "/" in run_id or "\\" in run_id or run_id in ("", ".", ".."):
        print(f"redloom: invalid run id {run_id!r}", file=sys.stderr)
        return EXIT_USAGE

    import asyncio

    from redloom.proxy.addon import RedloomAddon
    from redloom.proxy.control import ControlApi
    from redloom.proxy.runner import ProxySettings, start_proxy

    run_dir = settings.runs_dir / run_id
    proxy_settings = ProxySettings(listen_port=args.port, upstream=upstream)

    async def serve() -> None:
        addon = RedloomAddon(
            scope,
            run_dir,
            run_id=run_id,
            allow_untagged=args.allow_untagged,
            upstream=upstream,
            provider_hosts=providers,
        )
        proxy = await start_proxy(addon, proxy_settings)
        api = await ControlApi(addon, port=args.api_port).start()
        host, port = proxy.address
        print(f"proxy listening on http://{host}:{port}  (scope: {scope.data.engagement.name})")
        print(f"  run dir:   {run_dir}  (flows.db; stop traffic with: redloom kill {run_id})")
        print(f"  CA cert:   {proxy_settings.confdir.expanduser() / 'mitmproxy-ca-cert.pem'}")
        if upstream:
            print(f"  upstream:  http://{upstream[0]}:{upstream[1]} (scope is enforced first)")
        for host, port in providers:
            print(f"  provider:  {host}:{port} (TLS passthrough, metadata only)")
        print(f"  control:   http://127.0.0.1:{api.port}  (token in {run_dir / 'api.token'})")
        sys.stdout.flush()
        try:
            await proxy.task
        finally:
            await api.stop()
            addon.store.close()

    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        print("proxy stopped")
    return EXIT_OK


def _cmd_kill(settings: Settings, run_id: str | None, run_dir: Path | None, reason: str) -> int:
    if run_dir is None:
        if run_id is None:
            print("redloom: give a run id or --run-dir", file=sys.stderr)
            return EXIT_USAGE
        if "/" in run_id or "\\" in run_id or run_id in ("", ".", ".."):
            print(f"redloom: invalid run id {run_id!r}", file=sys.stderr)
            return EXIT_USAGE
        run_dir = settings.runs_dir / run_id
    if not run_dir.is_dir():
        print(f"redloom: run directory not found: {run_dir}", file=sys.stderr)
        return EXIT_USAGE
    path = write_kill_file(run_dir, reason, source="cli")
    print(f"KILL switch triggered: {path}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        settings = load_settings(args.config)
    except ConfigError as exc:
        print(f"redloom: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    setup_logging(settings.logging.level, settings.logging.format)
    log.debug("settings loaded", extra={"runs_dir": str(settings.runs_dir)})

    if args.command == "config":
        return _cmd_config(settings, args.json)
    if args.command == "scope":
        if args.scope_command == "validate":
            return _cmd_scope_validate(args.scope_file, args.verbose)
        if args.scope_command == "check":
            return _cmd_scope_check(args.scope_file, args.url, args.resolved_ip, args.verbose)
        parser.parse_args(["scope", "--help"])
        return EXIT_USAGE  # pragma: no cover - argparse exits
    if args.command == "run":
        return _cmd_run(args.scope)
    if args.command == "proxy":
        return _cmd_proxy(settings, args)
    if args.command == "kill":
        return _cmd_kill(settings, args.run_id, args.run_dir, args.reason)

    parser.print_help()
    return EXIT_USAGE
