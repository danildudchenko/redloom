"""Unit tests for proxy pieces that need no network: policy, governor, approvals, matcher."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from redloom.proxy.approvals import ApprovalGate
from redloom.proxy.governor import BudgetExhausted, Governor
from redloom.proxy.policy import approval_hit, forbidden_hit
from redloom.scope import parse_url

from proxy_harness import make_scope


@pytest.fixture
def policy_scope(tmp_path: Path):
    return make_scope(
        tmp_path,
        [{"url": "https://app.test/"}],
        engagement__environment="production",
        rules__forbidden=[
            {"methods": ["DELETE"], "paths": ["/api/Users/*"]},
            {"paths": ["/admin/reset*"]},
        ],
        rules__approval={"require_for": {"paths": ["/api/orders/*/cancel"], "max_body_bytes": 10}},
    )


@pytest.mark.parametrize(
    ("method", "path", "expected"),
    [
        ("DELETE", "/api/Users/1", "rules.forbidden[0]"),
        ("delete", "/API/USERS/1", "rules.forbidden[0]"),
        ("DELETE", "/api/x/../Users/1", "rules.forbidden[0]"),
        ("DELETE", "/api/Users%2F1", "rules.forbidden[0]"),
        ("DELETE", "/api//Users/1", "rules.forbidden[0]"),
        ("GET", "/api/Users/1", None),  # method does not match rule 0
        ("GET", "/admin/reset-all", "rules.forbidden[1]"),  # path-only rule: any method
        ("POST", "/admin/%72eset", "rules.forbidden[1]"),  # percent-encoded letter
        ("GET", "/administrator", None),
    ],
)
def test_forbidden_rules(policy_scope, method, path, expected):
    hit = forbidden_hit(policy_scope, method, parse_url(f"https://app.test{path}"))
    if expected is None:
        assert hit is None
    else:
        assert hit is not None and hit.rule.startswith(expected)


@pytest.mark.parametrize(
    ("method", "path", "size", "needs"),
    [
        ("GET", "/", 0, False),
        ("POST", "/", 0, True),  # production default: state-changing methods
        ("PATCH", "/", 0, True),
        ("GET", "/api/orders/7/cancel", 0, True),
        ("GET", "/api/orders/7/CANCEL", 0, True),
        ("GET", "/", 11, True),  # body over max_body_bytes
        ("GET", "/", 10, False),
    ],
)
def test_approval_requirements(policy_scope, method, path, size, needs):
    hit = approval_hit(policy_scope, method, parse_url(f"https://app.test{path}"), size)
    assert (hit is not None) is needs


def test_governor_budget_and_backoff():
    now = [100.0]

    async def scenario():
        gov = Governor(
            requests_per_second=1000, burst=5, max_concurrency=2, budget=2, clock=lambda: now[0]
        )
        await gov.acquire()
        gov.release()
        await gov.acquire()
        gov.release()
        with pytest.raises(BudgetExhausted):
            await gov.acquire()
        assert gov.remaining == 0
        # slot released after BudgetExhausted: concurrency is not leaked
        assert gov._slots._value == 2
        assert gov.observe(429) == 1.0
        assert gov.observe(503) == 2.0
        assert gov.observe(200) is None and gov._backoff == 0.0
        for _ in range(10):
            gov.observe(429)
        assert gov._backoff == 60.0

    asyncio.run(scenario())


def test_approval_gate_decide_timeout_and_deny_all():
    async def scenario():
        gate = ApprovalGate(timeout_seconds=0.2)
        seen = []
        gate.listeners.append(seen.append)
        waiter = asyncio.ensure_future(
            gate.wait(method="PUT", url="u", agent="a", task=None, reason="r")
        )
        await asyncio.sleep(0)
        assert gate.decide(seen[0].id, True)
        assert not gate.decide(seen[0].id, False)  # already decided
        assert (await waiter)[1] == "approved"
        assert (await gate.wait(method="PUT", url="u", agent="a", task=None, reason="r"))[1] == (
            "timeout"
        )
        killed = asyncio.ensure_future(
            gate.wait(method="PUT", url="u", agent="a", task=None, reason="r")
        )
        await asyncio.sleep(0)
        assert gate.deny_all() == 1
        assert (await killed)[1] == "killed"
        assert gate.pending() == []

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("scheme", "host", "port", "ip", "allowed"),
    [
        ("https", "allowed.test", 443, None, True),
        ("http", "allowed.test", 8080, None, True),  # url entry with /app/ prefix: path ignored
        ("https", "allowed.test", 8443, None, False),
        ("https", "secret.wild.test", 443, None, False),  # out-of-scope host
        ("https", "a.wild.test", 443, None, True),
        ("https", "10.20.0.5", 443, "10.20.0.5", True),
        ("https", "10.20.0.200", 443, "10.20.0.200", False),  # out-of-scope CIDR
        ("https", "allowed.test", 443, "127.0.0.1", False),  # rebinding guard
        ("https", "allowed.test", 443, "10.20.0.130", False),  # resolves into out-of-scope CIDR
        ("https", "2001:db8::10", 443, "2001:db8::10", True),  # bare IPv6 from a socket
        ("https", "0x7f.1", 443, None, False),
    ],
)
def test_check_connection(scope, scheme, host, port, ip, allowed):
    decision = scope.matcher.check_connection(scheme, host, port, resolved_ip=ip)
    assert decision.allowed is allowed, decision.reason


def test_check_connection_ignores_out_of_scope_url_with_path(scope):
    # https://allowed.test/admin/ is out of scope, but the host as a whole is not.
    assert scope.matcher.check_connection("https", "allowed.test", 443).allowed


def test_flow_store_rejects_unknown_columns_and_truncates(tmp_path: Path):
    from redloom.proxy.store import MAX_BODY_BYTES, FlowStore

    store = FlowStore(tmp_path / "flows.db")
    with pytest.raises(ValueError, match="unknown flows columns"):
        store.insert(kind="http", **{"url) VALUES (1); --": "x"})
    row_id = store.insert(kind="http", request_body=b"a" * (MAX_BODY_BYTES + 1))
    store.update(row_id, status=200)
    (row,) = store.rows()
    assert row["truncated"] == 1 and len(row["request_body"]) == MAX_BODY_BYTES
    assert row["status"] == 200
    store.close()
