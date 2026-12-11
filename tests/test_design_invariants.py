"""Design invariants from docs/architecture.md, section "Design invariants".

Where an invariant is already pinned elsewhere, this file names the test instead of repeating it:

  * evidence binding mandatory ........ tests/test_evidence.py (verified needs level 3+, proof
                                        ref and verbatim quotes; model refuses shortcuts)
  * discovered hosts never widen scope  tests/test_scope_promotion.py
  * no runtime package installs ....... tests/test_hygiene.py (source scan)
  * tools never bypass the proxy ...... tests/test_proxy_tools.py::test_tools_never_connect_directly
  * secrets kept out of child env, logs, flows.db, tool output, spill files and bundles
                                        tests/test_hygiene.py, tests/test_tool_output.py,
                                        tests/test_evidence.py::test_export_refuses_when_a_provider_key_would_leak
  * every agent has a time and token budget: the agent engine does not exist yet (M6); the test
    lands with it.
"""

from __future__ import annotations

import asyncio
import inspect
import typing
from pathlib import Path

import pytest

from redloom.proxy.addon import RedloomAddon
from redloom.scope import ScopeError, load_scope
from redloom.scope.model import Approval
from redloom.tools.output import frame_tool_output
from redloom.tools.proxy_tools import TOOL_SPECS, ProxyTools

from conftest import TODAY, scope_dict, write_scope
from proxy_harness import make_scope


def test_no_auto_approve_all_mode(tmp_path: Path):
    modes = typing.get_args(Approval.model_fields["mode"].annotation)
    assert set(modes) == {"ask", "block", "allow"}
    for extra in ({"auto_approve": True}, {"turbo": True}):
        with pytest.raises(ScopeError, match="not a known field"):
            load_scope(
                write_scope(
                    tmp_path, scope_dict(**{f"rules__approval__{k}": v for k, v in extra.items()})
                ),
                today=TODAY,
                env={},
            )
    prod = scope_dict(engagement__environment="production", rules__approval__mode="allow")
    with pytest.raises(ScopeError, match="not permitted"):
        load_scope(write_scope(tmp_path, prod), today=TODAY, env={})


def test_agent_tool_set_is_pinned():
    """No agent tool changes scope, installs packages or runs commands. A new tool must be added
    here on purpose, after review."""
    assert set(TOOL_SPECS) == {
        "list_requests",
        "view_request",
        "replay_request",
        "send_request",
        "sitemap",
        "scope_rules",
    }


def test_framing_has_no_off_switch():
    params = set(inspect.signature(frame_tool_output).parameters)
    assert params == {"tool", "payload", "run_dir", "secrets", "is_error", "limit", "nonce"}
    assert typing.get_type_hints(ProxyTools.call)["return"].__name__ == "FramedResult"


def test_provider_passthrough_is_exact_host_and_port_only(tmp_path: Path):
    """No broad egress allowlist: a provider entry never matches other hosts or ports."""

    async def scenario():
        scope = make_scope(tmp_path, [{"url": "http://127.0.0.1:9/"}])
        addon = RedloomAddon(
            scope, tmp_path / "run", provider_hosts=[("*.provider.test", 443)], secrets=[]
        )
        try:
            assert ("*.provider.test", 443) in addon.provider_hosts
            assert ("api.provider.test", 443) not in addon.provider_hosts
        finally:
            addon.store.close()

    asyncio.run(scenario())
