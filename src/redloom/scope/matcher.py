"""Scope matching. One implementation, used by the CLI, the tool layer and the proxy addon.

Semantics (see docs/scope-file.md):
  * A request is ALLOWED only if it matches an in-scope entry and no out-of-scope entry.
  * Anything the strict parser rejects is BLOCKED.
  * In-scope path prefixes must hold for every server-side interpretation of the path and are
    case-sensitive; out-of-scope prefixes block if any interpretation matches, case-insensitively.
  * In-scope host/CIDR entries without explicit ports allow only the scheme default ports;
    out-of-scope host/CIDR entries without explicit ports/schemes block every port and scheme.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from redloom.scope.model import TargetEntry
from redloom.scope.urls import (
    DEFAULT_PORTS,
    Host,
    IPAddress,
    ParsedUrl,
    UrlRejected,
    parse_host,
    parse_ip,
    parse_url,
    path_has_prefix,
    remove_dot_segments,
)

ListName = Literal["in_scope", "out_of_scope"]
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_IPV4_PREFIX = 16  # in-scope CIDRs may not be wider than /16 (65,536 addresses)
MAX_IPV6_PREFIX = 112  # same address count for IPv6


class EntryError(ValueError):
    """A scope entry is invalid. The message is shown to the user."""


@dataclass(frozen=True)
class Rule:
    list_name: ListName
    index: int
    kind: Literal["url", "host", "wildcard", "cidr"]
    raw: str
    schemes: frozenset[str]  # empty = any
    ports: frozenset[int]  # empty = any (only for out-of-scope host/cidr without ports)
    host: Host | None = None  # url/host/wildcard
    network: IPNetwork | None = None  # cidr
    path_prefix: str = "/"  # url entries only
    origin: Literal["scope-file", "promoted"] = "scope-file"

    @property
    def label(self) -> str:
        where = "promoted" if self.origin == "promoted" else self.list_name
        return f"{where}[{self.index}] {self.kind} {self.raw!r}"

    def _host_matches(self, host: Host) -> bool:
        if self.kind == "cidr":
            return host.ip is not None and self.network is not None and host.ip in self.network
        if self.host is None:  # fail closed; compile_entry always sets host for these kinds
            return False
        if self.kind == "wildcard":
            return host.kind == "dns" and host.value.endswith("." + self.host.value)
        return host.value == self.host.value and host.kind == self.host.kind

    def _scheme_port_matches(self, url: ParsedUrl) -> bool:
        if self.schemes and url.scheme not in self.schemes:
            return False
        if self.ports:
            return url.port in self.ports
        if self.list_name == "in_scope" and self.kind != "url":
            return url.default_port  # no explicit ports: only the scheme's default port
        return True

    def matches(self, url: ParsedUrl) -> bool:
        if not self._host_matches(url.host) or not self._scheme_port_matches(url):
            return False
        if self.kind != "url" or self.path_prefix == "/":
            return True
        candidates = url.path_candidates()
        if self.list_name == "out_of_scope":
            return any(path_has_prefix(p, self.path_prefix, casefold=True) for p in candidates)
        return all(path_has_prefix(p, self.path_prefix) for p in candidates)

    def covers_ip(self, ip: IPAddress) -> bool:
        if self.kind == "cidr":
            return self.network is not None and ip in self.network
        return self.host is not None and self.host.ip is not None and self.host.ip == ip


def compile_entry(entry: TargetEntry, list_name: ListName, index: int) -> Rule:
    """Turn a scope file entry into a Rule, enforcing breadth limits on in-scope entries."""
    where = f"targets.{list_name}[{index}]"
    explicit_schemes = frozenset(entry.schemes or ())
    explicit_ports = frozenset(entry.ports or ())

    if entry.url is not None:
        raw = entry.url
        if "?" in raw or "#" in raw:
            raise EntryError(f"{where}.url: must not contain a query string or fragment: {raw!r}")
        try:
            url = parse_url(raw)
        except UrlRejected as exc:
            raise EntryError(f"{where}.url: {exc}") from exc
        if list_name == "in_scope":
            schemes, ports = frozenset({url.scheme}), frozenset({url.port})
        else:
            # Out-of-scope URLs block both schemes; an explicit non-default port narrows them.
            schemes = frozenset()
            ports = frozenset() if url.default_port else frozenset({url.port})
        return Rule(
            list_name,
            index,
            "url",
            raw,
            schemes=schemes,
            ports=ports,
            host=url.host,
            path_prefix=remove_dot_segments(url.path),
        )

    if entry.host is not None:
        raw = entry.host
        try:
            host = parse_host(raw, allow_wildcard=True)
        except UrlRejected as exc:
            raise EntryError(f"{where}.host: {exc}") from exc
        if host.kind == "wildcard":
            if list_name == "in_scope" and host.value.count(".") < 1:
                raise EntryError(
                    f"{where}.host: wildcard {raw!r} is too broad; it would match a whole "
                    "top-level domain. Use at least '*.example.com'"
                )
            kind: Literal["host", "wildcard"] = "wildcard"
        else:
            kind = "host"
        schemes = explicit_schemes or (
            frozenset(DEFAULT_PORTS) if list_name == "in_scope" else frozenset()
        )
        return Rule(list_name, index, kind, raw, schemes=schemes, ports=explicit_ports, host=host)

    raw = entry.cidr or ""
    try:
        network = ipaddress.ip_network(raw, strict=True)
    except ValueError as exc:
        raise EntryError(f"{where}.cidr: invalid network {raw!r}: {exc}") from exc
    if list_name == "in_scope":
        limit = MAX_IPV4_PREFIX if network.version == 4 else MAX_IPV6_PREFIX
        if network.prefixlen < limit:
            raise EntryError(
                f"{where}.cidr: {raw!r} is wider than /{limit} "
                f"({network.num_addresses:,} addresses); split it into /{limit} or narrower ranges"
            )
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        mapped = ipaddress.IPv6Address(int(network.network_address)).ipv4_mapped
        if mapped is not None:
            network = ipaddress.IPv4Network((int(mapped), network.prefixlen - 96))
    schemes = explicit_schemes or (
        frozenset(DEFAULT_PORTS) if list_name == "in_scope" else frozenset()
    )
    return Rule(
        list_name, index, "cidr", raw, schemes=schemes, ports=explicit_ports, network=network
    )


@dataclass(frozen=True)
class Decision:
    allowed: bool
    url: str  # normalised URL, or the raw input if it could not be parsed
    reason: str
    rule: Rule | None = None

    @property
    def verdict(self) -> str:
        return "ALLOWED" if self.allowed else "BLOCKED"


class ScopeMatcher:
    def __init__(
        self,
        in_scope: Iterable[Rule],
        out_of_scope: Iterable[Rule],
        *,
        block_private_resolution: bool = True,
    ) -> None:
        self.in_scope = tuple(in_scope)
        self.out_of_scope = tuple(out_of_scope)
        self.block_private_resolution = block_private_resolution
        if not self.in_scope:
            raise EntryError("targets.in_scope must contain at least one entry")

    def check(self, url: str) -> Decision:
        try:
            parsed = parse_url(url)
        except UrlRejected as exc:
            return Decision(False, url, f"rejected URL: {exc}")
        return self.check_parsed(parsed)

    def check_parsed(self, parsed: ParsedUrl) -> Decision:
        normalized = str(parsed)
        for rule in self.out_of_scope:
            if rule.matches(parsed):
                return Decision(False, normalized, f"matches out-of-scope entry {rule.label}", rule)
        for rule in self.in_scope:
            if rule.matches(parsed):
                return Decision(True, normalized, f"matches in-scope entry {rule.label}", rule)
        reason = "no in-scope entry matches this scheme/host/port/path"
        for rule in self.in_scope:
            if rule.kind == "wildcard" and rule.host and parsed.host.value == rule.host.value:
                reason += (
                    f" (wildcard {rule.raw!r} covers subdomains only, not the apex "
                    f"{parsed.host.value!r}; add it as its own entry if it is in scope)"
                )
                break
        if (idn := parsed.host.idn_display()) is not None:
            reason += f" (host is an IDN that displays as {idn!r})"
        return Decision(False, normalized, reason)

    def check_resolved(self, url: str, resolved_ip: str) -> Decision:
        """Check a URL together with the IP address its host resolved to.

        Used by the proxy at connection time. Blocks when the resolved address is in an
        out-of-scope range, and (by default) when an in-scope *hostname* resolves to a
        non-public address that no in-scope IP/CIDR entry covers (DNS rebinding guard).
        """
        decision = self.check(url)
        if not decision.allowed:
            return decision
        return self._check_ip(parse_url(url), resolved_ip, decision)

    def check_connection(
        self, scheme: str, host: str, port: int, resolved_ip: str | None = None
    ) -> Decision:
        """Check a server connection (no path known yet), as the proxy does before connecting.

        Allowed when some in-scope entry covers scheme/host/port (ignoring URL path prefixes)
        and no out-of-scope entry covers the whole host (out-of-scope URL entries with a path
        are left to the per-request check). With ``resolved_ip`` the DNS checks of
        ``check_resolved`` apply too.
        """
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"  # bare IPv6 literal from a socket address
        raw = f"{scheme}://{host}:{port}/"
        try:
            parsed = parse_url(f"{scheme}://{parse_host(host).for_url}:{port}/")
        except UrlRejected as exc:
            return Decision(False, raw, f"rejected connection target: {exc}")
        normalized = str(parsed)
        for rule in self.out_of_scope:
            if rule.path_prefix == "/" and rule.matches(parsed):
                return Decision(False, normalized, f"matches out-of-scope entry {rule.label}", rule)
        rule = next(
            (
                r
                for r in self.in_scope
                if r._host_matches(parsed.host) and r._scheme_port_matches(parsed)
            ),
            None,
        )
        if rule is None:
            return Decision(False, normalized, "no in-scope entry covers this scheme/host/port")
        decision = Decision(True, normalized, f"matches in-scope entry {rule.label}", rule)
        if resolved_ip is None:
            return decision
        return self._check_ip(parsed, resolved_ip, decision)

    def _check_ip(self, parsed: ParsedUrl, resolved_ip: str, decision: Decision) -> Decision:
        try:
            ip = parse_ip(resolved_ip)
        except UrlRejected as exc:
            return Decision(False, decision.url, f"unusable resolved address: {exc}")
        for rule in self.out_of_scope:
            if rule.kind in ("cidr", "host") and rule.covers_ip(ip):
                return Decision(
                    False,
                    decision.url,
                    f"host resolves to {ip}, which matches out-of-scope entry {rule.label}",
                    rule,
                )
        if parsed.host.kind == "dns" and self.block_private_resolution and not ip.is_global:
            localhost = parsed.host.value == "localhost" or parsed.host.value.endswith(".localhost")
            if localhost and ip.is_loopback:
                return decision
            if not any(rule.covers_ip(ip) for rule in self.in_scope):
                return Decision(
                    False,
                    decision.url,
                    f"host {parsed.host.value!r} resolves to non-public address {ip} that no "
                    "in-scope IP/CIDR entry covers (possible DNS rebinding); add it to in_scope "
                    "or set rules.dns.block_private_resolution: false",
                )
        return decision
