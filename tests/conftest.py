"""Shared fixtures. All hosts are reserved test names (.test, RFC 2606) or documentation /
private address ranges; tests never make network connections."""

from __future__ import annotations

import copy
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from redloom.scope import Scope, load_scope

TODAY = date(2026, 12, 9)

BASE_SCOPE: dict[str, Any] = {
    "version": 1,
    "engagement": {
        "name": "Unit test engagement",
        "environment": "staging",
        "authorization": {
            "statement": "Synthetic scope for unit tests",
            "reference": "TEST-1",
            "authorized_by": "test-suite",
            "valid_from": date(2020, 1, 1),
            "valid_until": date(2099, 12, 31),
        },
    },
    "targets": {
        "in_scope": [
            {"url": "https://allowed.test/"},
            {"url": "http://allowed.test:8080/app/"},
            {"host": "api.allowed.test"},
            {"host": "ports.allowed.test", "ports": [8443]},
            {"host": "*.wild.test"},
            {"host": "xn--bcher-kva.test"},
            {"host": "192.0.2.10"},
            {"host": "[2001:db8::10]"},
            {"cidr": "10.20.0.0/24"},
        ],
        "out_of_scope": [
            {"url": "https://allowed.test/admin/"},
            {"host": "secret.wild.test"},
            {"cidr": "10.20.0.128/25"},
        ],
    },
}


def scope_dict(**overrides: Any) -> dict[str, Any]:
    """Deep copy of BASE_SCOPE with dotted-path overrides, e.g. {"rules.approval.mode": "allow"}."""
    data = copy.deepcopy(BASE_SCOPE)
    for dotted, value in overrides.items():
        keys = dotted.split("__")
        node = data
        for key in keys[:-1]:
            node = node.setdefault(key, {})
        node[keys[-1]] = value
    return data


def write_scope(tmp_path: Path, data: Any, name: str = "scope.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return path


@pytest.fixture
def scope(tmp_path: Path) -> Scope:
    return load_scope(write_scope(tmp_path, scope_dict()), today=TODAY, env={})


@pytest.fixture(autouse=True)
def _reset_redloom_logging():
    """setup_logging() binds handlers to streams that pytest closes after each test."""
    import logging

    yield
    logger = logging.getLogger("redloom")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    logger.propagate = True
