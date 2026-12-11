"""Approved scope vs discovered hosts.

Hosts the proxy sees in responses (redirects, links, scripts) are *discovered*: recorded for
coverage, never allowed. A discovered host only becomes reachable when the operator promotes it
(``redloom scope promote``), which is recorded with who, when and why. A promotion is compiled by
the same code as a scope-file entry, so every scope-file safety rule still applies, plus:

  * in a ``production`` engagement only an exact host or a single IP can be promoted
    (no wildcards, no CIDR ranges);
  * a host that an out-of-scope entry covers cannot be promoted (out of scope always wins);
  * a host that is already in scope is refused (nothing to promote).

Agents cannot promote: their flows.db handle is read-only and no agent tool writes promotions.
"""

from __future__ import annotations

import dataclasses
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from redloom.scope.loader import Scope
from redloom.scope.matcher import EntryError, Rule, ScopeMatcher, compile_entry
from redloom.scope.model import TargetEntry
from redloom.scope.urls import DEFAULT_PORTS, UrlRejected, parse_host

MAX_REASON_CHARS = 500


class PromotionError(ValueError):
    """A promotion was refused. The message is shown to the operator."""


@dataclass(frozen=True)
class Promotion:
    id: int
    ts: float
    host: str
    by: str
    reason: str


def _split_port(text: str) -> tuple[str, list[int] | None]:
    if text.startswith("["):
        host, _, rest = text.partition("]")
        host += "]"
        if rest.startswith(":") and rest[1:].isdigit():
            return host, [int(rest[1:])]
        if rest:
            raise PromotionError(f"cannot parse {text!r}")
        return host, None
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise PromotionError(f"invalid port in {text!r}")
        return host, [int(port)]
    return text, None


def entry_for(text: str) -> TargetEntry:
    """``host``, ``host:port``, ``*.domain``, an IP, ``[v6]:port`` or a CIDR -> scope entry."""
    text = text.strip()
    if "://" in text:
        raise PromotionError("give a host (optionally host:port), not a URL")
    if not text or any(c in text for c in "?#@ \t"):
        raise PromotionError(f"not a host: {text!r}")
    if "/" in text:
        try:
            ipaddress.ip_network(text, strict=True)
        except ValueError as exc:
            raise PromotionError(f"invalid CIDR {text!r}: {exc}") from exc
        return TargetEntry(cidr=text)
    host, ports = _split_port(text)
    return TargetEntry(host=host, ports=ports)


def compile_promotion(scope: Scope, text: str, index: int) -> Rule:
    """Validate a promotion against the scope file's rules; return the in-scope Rule it adds."""
    entry = entry_for(text)
    broad = entry.cidr is not None or (entry.host or "").startswith("*")
    if scope.data.engagement.environment == "production" and broad:
        raise PromotionError(
            "production engagement: only an exact host or single IP can be promoted"
        )
    try:
        rule = compile_entry(entry, "in_scope", index)
    except EntryError as exc:
        raise PromotionError(str(exc).replace(f"targets.in_scope[{index}]", "promotion")) from exc
    rule = dataclasses.replace(rule, origin="promoted")
    probe = _probe_host(rule)
    pairs = [(s, p) for s in sorted(rule.schemes) for p in (rule.ports or {DEFAULT_PORTS[s]})]
    for scheme, port in pairs:
        for out in scope.out_of_scope_rules:
            if out.path_prefix == "/" and out.matches(_parsed(scheme, probe, port)):
                raise PromotionError(f"{text!r} is covered by out-of-scope {out.label}")
    if rule.kind == "host" and all(
        scope.matcher.check_connection(scheme, probe, port).allowed for scheme, port in pairs
    ):
        raise PromotionError(f"{text!r} is already in scope")
    return rule


def _probe_host(rule: Rule) -> str:
    """A concrete host name/IP the rule covers, for the out-of-scope and duplicate checks."""
    if rule.kind == "cidr" and rule.network is not None:
        addr = rule.network.network_address
        return str(addr) if addr.version == 4 else f"[{addr}]"
    if rule.host is None:  # pragma: no cover - compile_entry always sets it
        raise PromotionError("internal error: rule without host")
    if rule.kind == "wildcard":
        return f"x.{rule.host.value}"
    return rule.host.for_url


def _parsed(scheme: str, host: str, port: int):
    from redloom.scope.urls import parse_url

    return parse_url(f"{scheme}://{host}:{port}/")


def scope_with_promotions(
    scope: Scope,
    promotions: Iterable[Promotion],
    *,
    never: Iterable[tuple[str, int]] = (),
) -> tuple[Scope, list[tuple[Promotion, str]]]:
    """The scope file plus valid promotions. Returns (scope, [(refused promotion, reason)]).

    ``never`` lists host:port pairs no promotion may cover (the LLM provider endpoints).
    """
    rules: list[Rule] = []
    refused: list[tuple[Promotion, str]] = []
    never = tuple(never)
    for promo in promotions:
        try:
            rule = compile_promotion(scope, promo.host, promo.id)
            single = ScopeMatcher((rule,), ())
            for host, port in never:
                if any(single.check_connection(s, host, port).allowed for s in DEFAULT_PORTS):
                    raise PromotionError(f"{promo.host!r} would cover LLM provider {host}:{port}")
            rules.append(rule)
        except PromotionError as exc:
            refused.append((promo, str(exc)))
    if not rules:
        return scope, refused
    old = scope.matcher
    matcher = ScopeMatcher(
        (*old.in_scope, *rules),
        old.out_of_scope,
        block_private_resolution=old.block_private_resolution,
    )
    return dataclasses.replace(scope, matcher=matcher), refused


def check_reason(reason: str) -> str:
    reason = reason.strip()
    if not reason:
        raise PromotionError("a reason is required")
    if len(reason) > MAX_REASON_CHARS:
        raise PromotionError(f"reason is longer than {MAX_REASON_CHARS} characters")
    return reason


def normalise_discovered(text: str) -> str | None:
    """Canonical ``host`` or ``host:port`` (non-default ports only) for the discovered list, or
    None if it is not a usable host."""
    try:
        host, ports = _split_port(text.strip())
        parsed = parse_host(host)
    except (PromotionError, UrlRejected):
        return None
    port = ports[0] if ports else None
    return parsed.for_url + (f":{port}" if port and port not in (80, 443) else "")


def discovered_in_scope(scope: Scope, entry: str) -> bool:
    """Whether a discovered ``host`` / ``host:port`` is reachable under ``scope``."""
    try:
        host, ports = _split_port(entry)
    except PromotionError:
        return False
    pairs = [(s, p) for s in DEFAULT_PORTS for p in (ports or [DEFAULT_PORTS[s]])]
    return any(scope.matcher.check_connection(s, host, p).allowed for s, p in pairs)
