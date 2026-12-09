"""Command-line entry point: ``redloom``."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from redloom import __version__
from redloom.config import ConfigError, Settings, load_settings
from redloom.logs import setup_logging

log = logging.getLogger("redloom.cli")

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_CONFIG = 3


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

    parser.print_help()
    return EXIT_USAGE
