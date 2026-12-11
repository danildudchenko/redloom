"""Approved vs discovered scope: discovery never widens scope; promotion is an explicit, recorded
operator action that still obeys every scope-file safety rule."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from redloom.cli import EXIT_OK, EXIT_REFUSED, EXIT_USAGE, main
from redloom.proxy.addon import hosts_in_text
from redloom.proxy.store import FlowStore
from redloom.scope import load_scope
from redloom.scope.promotion import (
    Promotion,
    PromotionError,
    check_reason,
    compile_promotion,
    discovered_in_scope,
    normalise_discovered,
    scope_with_promotions,
)

from conftest import TODAY, scope_dict, write_scope
from proxy_harness import AGENT, LOCAL, Origin, make_scope, proxy_connect, proxy_request
from proxy_harness import redloom_proxy as _proxy


def promo(host: str, i: int = 1) -> Promotion:
    return Promotion(id=i, ts=0.0, host=host, by="tester", reason="seen in JS, client confirmed")


# --------------------------------------------------------------------------- rules


def test_promoted_host_becomes_allowed_and_is_labelled(scope):
    merged, refused = scope_with_promotions(scope, [promo("new.test")])
    assert refused == []
    decision = merged.matcher.check("https://new.test/x")
    assert decision.allowed and "promoted[1] host 'new.test'" in decision.reason
    assert not scope.matcher.check("https://new.test/x").allowed  # original scope unchanged


def test_promotion_with_port_allows_only_that_port(scope):
    merged, _ = scope_with_promotions(scope, [promo("new.test:8443")])
    assert merged.matcher.check("https://new.test:8443/").allowed
    assert not merged.matcher.check("https://new.test/").allowed


@pytest.mark.parametrize(
    ("host", "why"),
    [
        ("*.test", "too broad"),
        ("10.0.0.0/8", "wider than /16"),
        ("secret.wild.test", "out-of-scope"),
        ("10.20.0.200", "out-of-scope"),
        ("192.0.2.10", "already in scope"),
        ("api.allowed.test", "already in scope"),
        ("https://new.test/", "not a URL"),
        ("new.test/path", "invalid CIDR"),
        ("user@new.test", "not a host"),
        ("new.test:0", "invalid port"),
        ("", "not a host"),
    ],
)
def test_promotion_obeys_scope_file_safety_rules(scope, host, why):
    with pytest.raises(PromotionError, match=why):
        compile_promotion(scope, host, 1)


def test_production_allows_only_exact_hosts(tmp_path: Path):
    prod = load_scope(
        write_scope(
            tmp_path,
            scope_dict(engagement__environment="production", rules__approval__mode="ask"),
        ),
        today=TODAY,
        env={},
    )
    for host in ("*.corp.test", "10.30.0.0/24"):
        with pytest.raises(PromotionError, match="production"):
            compile_promotion(prod, host, 1)
    assert compile_promotion(prod, "new.test", 1).origin == "promoted"
    assert compile_promotion(prod, "192.0.2.99", 1).origin == "promoted"


def test_promotion_may_not_cover_an_llm_provider(scope):
    merged, refused = scope_with_promotions(
        scope, [promo("*.provider.test")], never=[("api.provider.test", 443)]
    )
    assert merged is scope and "LLM provider" in refused[0][1]


def test_reason_is_required():
    with pytest.raises(PromotionError):
        check_reason("   ")
    with pytest.raises(PromotionError):
        check_reason("x" * 501)
    assert check_reason("  ok ") == "ok"


def test_discovery_parsing_is_string_only():
    text = (
        '<a href="https://a.test/x">x</a> <script src="//cdn.b.test/y.js"></script> '
        "ws = new WebSocket('wss://ws.c.test/s'); plain d.test is not a URL; http://[2001:db8::1]/ "
        "http://192.0.2.5:8080/x https://e.test:443/"
    )
    assert hosts_in_text(text) == [
        "a.test",
        "cdn.b.test",
        "ws.c.test",
        "[2001:db8::1]",
        "192.0.2.5:8080",
        "e.test:443",
    ]
    assert normalise_discovered("CDN.B.Test") == "cdn.b.test"
    assert normalise_discovered("e.test:443") == "e.test"
    assert normalise_discovered("192.0.2.5:8080") == "192.0.2.5:8080"
    assert normalise_discovered("bad host") is None


def test_discovered_entry_scope_state_respects_port(scope):
    assert discovered_in_scope(scope, "allowed.test")
    assert not discovered_in_scope(scope, "allowed.test:9999")
    merged, _ = scope_with_promotions(scope, [promo("allowed.test:9999")])
    assert discovered_in_scope(merged, "allowed.test:9999")


# --------------------------------------------------------------------------- proxy


class RecordingResolver:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def __call__(self, host: str, port: int) -> list[str]:
        self.calls.append(host)
        return ["192.0.2.1"]


def test_discovered_hosts_are_recorded_blocked_and_never_resolved(tmp_path: Path):
    async def scenario():
        page = b'<script src="//cdn.other.test/a.js"></script><a href="https://docs.other.test/">'
        origin = await Origin(
            handler=lambda s: (
                302,
                {"Location": "http://other.test/next", "Content-Type": "text/html"},
                page,
            )
        ).start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        resolver = RecordingResolver()
        async with _proxy(tmp_path, scope, resolver=resolver) as proxy:
            resp = await proxy_request(proxy.address, "GET", f"{origin.base}/", AGENT)
            assert resp.status == 302
            store = proxy.addon.store
            found = {r["host"]: r["source"] for r in store.discovered()}
            assert found == {
                "other.test": "header",
                "cdn.other.test": "body",
                "docs.other.test": "body",
            }
            # Being discovered does not make a host reachable.
            resp = await proxy_request(proxy.address, "GET", "http://other.test/next", AGENT)
            assert resp.status == 403 and resp.headers["x-redloom-blocked"] == "out-of-scope"
            resp, _, writer = await proxy_connect(proxy.address, "cdn.other.test:443")
            writer.close()
            assert resp.status == 403
            blocked = store.rows("blocked = 1")
            assert {(r["kind"], r["host"]) for r in blocked} == {
                ("http", "other.test"),
                ("connect", "cdn.other.test"),
            }
            # Scope is checked before resolution: no DNS lookup for any out-of-scope host.
            assert resolver.calls == []
            assert {r["host"] for r in store.discovered()} >= {"other.test", "cdn.other.test"}
        await origin.stop()

    asyncio.run(scenario())


def test_cli_promotion_takes_effect_on_the_running_proxy(tmp_path: Path, capsys):
    async def scenario():
        main_origin = await Origin().start()
        other = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{main_origin.base}/"}])
        run_dir = tmp_path / "runs" / "run1"
        target = f"{LOCAL}:{other.port}"
        async with _proxy(tmp_path, scope) as proxy:
            resp = await proxy_request(proxy.address, "GET", f"{other.base}/a", AGENT)
            assert resp.status == 403 and other.seen == []

            code = main(["scope", "discovered", "--run-dir", str(run_dir)])
            out = capsys.readouterr().out
            assert code == EXIT_OK and f"{target} " in out and "discovered" in out

            argv = ["scope", "promote", "--run-dir", str(run_dir), target]
            assert main([*argv, "--reason", "listed in SOW appendix B", "--by", "lead"]) == 0
            assert "PROMOTED" in capsys.readouterr().out

            resp = await proxy_request(proxy.address, "GET", f"{other.base}/a", AGENT)
            assert resp.status == 200 and len(other.seen) == 1
            (row,) = proxy.addon.store.promotions()
            assert (row["host"], row["by"], row["reason"]) == (
                target,
                "lead",
                "listed in SOW appendix B",
            )
            assert row["ts"] > 0
            main(["scope", "discovered", "--run-dir", str(run_dir)])
            line = next(x for x in capsys.readouterr().out.splitlines() if target in x)
            assert "promoted" in line

            # The same host twice is refused: it is already in scope now.
            assert main([*argv, "--reason", "again"]) == EXIT_REFUSED
        await main_origin.stop()
        await other.stop()

    asyncio.run(scenario())


def test_invalid_promotion_in_db_is_ignored_by_proxy(tmp_path: Path):
    """Even a promotion written around the CLI is re-validated by the proxy."""

    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        async with _proxy(tmp_path, scope) as proxy:
            side = FlowStore(proxy.addon.store.path)
            side.add_promotion("*.test", "someone", "too broad")
            side.close()
            resp = await proxy_request(proxy.address, "GET", "http://x.other.test/", AGENT)
            assert resp.status == 403
            (event,) = proxy.addon.store.events("promotion-refused")
            assert event["host"] == "*.test" and "too broad" in event["reason"]
        await origin.stop()

    asyncio.run(scenario())


def test_cli_promote_refusals(tmp_path: Path, capsys):
    async def scenario():
        origin = await Origin().start()
        scope = make_scope(tmp_path, [{"url": f"{origin.base}/"}])
        run_dir = tmp_path / "runs" / "run1"
        async with _proxy(tmp_path, scope):
            pass
        await origin.stop()
        base = ["scope", "promote", "--run-dir", str(run_dir)]
        assert main([*base, "*.test", "--reason", "x"]) == EXIT_REFUSED
        assert "too broad" in capsys.readouterr().err
        assert main([*base, "new.test", "--reason", "  "]) == EXIT_REFUSED
        with pytest.raises(SystemExit):
            main([*base, "new.test"])  # --reason is required
        missing = ["scope", "promote", "--run-dir", str(tmp_path / "nope"), "a.test"]
        assert main([*missing, "--reason", "x"]) == EXIT_USAGE
        # The scope file changed after the proxy started: refuse, the proxy would not see it.
        scope.path.write_text(scope.path.read_text(encoding="utf-8") + "\n# edited\n", "utf-8")
        assert main([*base, "new.test", "--reason", "x"]) == EXIT_REFUSED
        assert "changed since the proxy started" in capsys.readouterr().err
        store = FlowStore(run_dir / "flows.db")
        assert store.promotions() == []
        store.close()

    asyncio.run(scenario())
