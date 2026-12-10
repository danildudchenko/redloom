"""Strict URL and host parsing shared by the scope matcher, the proxy addon and agent tools.

Design rule: anything ambiguous is *rejected*, never guessed. Different HTTP stacks disagree on
edge cases (userinfo, backslashes, numeric IPv4 shorthands, IDN mapping), and a scope check that
interprets a URL differently from the client that sends it can be bypassed. Rejected URLs are
treated as out of scope by callers.

Accepted:
  * schemes ``http`` and ``https`` only, written as ``scheme://``
  * hosts: ASCII DNS names (IDNs must be in punycode ``xn--`` form), canonical dotted-decimal
    IPv4, bracketed IPv6 (IPv4-mapped ``::ffff:a.b.c.d`` is normalised to IPv4)
  * an optional port 1-65535
Rejected (non-exhaustive):
  * userinfo (``user@host``), control characters, whitespace, backslashes
  * non-ASCII or percent-encoded hosts, empty labels, more than one trailing dot
  * numeric hosts that are not canonical dotted-decimal (``127.1``, ``2130706433``,
    ``0177.0.0.1``, ``0x7f.0.0.1``), IPv6 zone identifiers
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import unquote

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

HostKind = Literal["dns", "ipv4", "ipv6", "wildcard"]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://")
_FORBIDDEN_CHARS_RE = re.compile(r"[\x00-\x20\x7f\\]")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]*|[0-9]+)$")
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_MAX_HOST_LEN = 253


class UrlRejected(ValueError):
    """The URL or host is malformed or ambiguous and must not be used."""


@dataclass(frozen=True)
class Host:
    value: str  # normalised: lowercase, no trailing dot; IPs in canonical form; no brackets
    kind: HostKind
    ip: IPAddress | None = None

    @property
    def is_ip(self) -> bool:
        return self.ip is not None

    @property
    def for_url(self) -> str:
        return f"[{self.value}]" if self.kind == "ipv6" else self.value

    def idn_display(self) -> str | None:
        """Unicode form if any label is punycode, else None (used to explain lookalikes)."""
        if self.kind != "dns" or "xn--" not in self.value:
            return None
        try:
            return self.value.encode("ascii").decode("idna")
        except UnicodeError:  # pragma: no cover - parse_host already validated labels
            return None


@dataclass(frozen=True)
class ParsedUrl:
    scheme: str
    host: Host
    port: int
    path: str  # raw path as sent (always starts with "/")
    query: str = ""
    _candidates: tuple[str, ...] = field(default=(), repr=False, compare=False)

    @property
    def default_port(self) -> bool:
        return self.port == DEFAULT_PORTS[self.scheme]

    def __str__(self) -> str:
        port = "" if self.default_port else f":{self.port}"
        query = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{self.host.for_url}{port}{self.path}{query}"

    def path_candidates(self) -> tuple[str, ...]:
        """Every plausible server-side interpretation of the path (see ``path_variants``)."""
        return self._candidates or path_variants(self.path)


def _strip_ipv6_mapped(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_ip(text: str) -> IPAddress:
    """Parse a canonical IP literal (no brackets). IPv4-mapped IPv6 is normalised to IPv4."""
    if "%" in text:
        raise UrlRejected(f"IPv6 zone identifiers are not allowed: {text!r}")
    try:
        return _strip_ipv6_mapped(ipaddress.ip_address(text))
    except ValueError as exc:
        raise UrlRejected(f"invalid IP address {text!r}: {exc}") from exc


def _host_from_ip(ip: IPAddress) -> Host:
    kind: HostKind = "ipv4" if isinstance(ip, ipaddress.IPv4Address) else "ipv6"
    return Host(value=str(ip), kind=kind, ip=ip)


def parse_host(raw: str, *, allow_wildcard: bool = False) -> Host:
    """Parse and normalise a host (no port). Brackets are required for IPv6."""
    if not raw:
        raise UrlRejected("empty host")
    if _FORBIDDEN_CHARS_RE.search(raw):
        raise UrlRejected(f"host contains whitespace, control characters or backslashes: {raw!r}")

    if raw.startswith("["):
        if not raw.endswith("]"):
            raise UrlRejected(f"unterminated IPv6 literal: {raw!r}")
        inner = raw[1:-1]
        try:
            ip = ipaddress.IPv6Address(inner) if "%" not in inner else None
        except ValueError as exc:
            raise UrlRejected(f"invalid IPv6 literal {raw!r}: {exc}") from exc
        if ip is None:
            raise UrlRejected(f"IPv6 zone identifiers are not allowed: {raw!r}")
        return _host_from_ip(_strip_ipv6_mapped(ip))

    if not raw.isascii():
        raise UrlRejected(
            f"non-ASCII hostname {raw!r}; write internationalised names in punycode (xn--) form"
        )
    if "%" in raw:
        raise UrlRejected(f"percent-encoded hostnames are not allowed: {raw!r}")
    if ":" in raw:
        raise UrlRejected(f"IPv6 addresses must be in brackets: {raw!r}")

    host = raw.lower()
    if host.endswith("."):
        host = host[:-1]  # one trailing dot = fully-qualified form of the same name
    if not host or host.endswith(".") or host.startswith(".") or ".." in host:
        raise UrlRejected(f"hostname has empty labels: {raw!r}")
    if len(host) > _MAX_HOST_LEN:
        raise UrlRejected(f"hostname longer than {_MAX_HOST_LEN} characters")

    labels = host.split(".")
    if _NUMERIC_LABEL_RE.match(labels[-1]):
        # Per the WHATWG URL standard a numeric last label makes the whole host an IPv4 address,
        # including shorthand/decimal/octal/hex forms. Only canonical dotted-decimal is accepted.
        try:
            return _host_from_ip(ipaddress.IPv4Address(host))
        except ValueError as exc:
            raise UrlRejected(
                f"ambiguous numeric host {raw!r}: only canonical dotted-decimal IPv4 "
                "(e.g. 127.0.0.1) is accepted, not decimal/octal/hex or shortened forms"
            ) from exc

    kind: HostKind = "dns"
    if labels[0] == "*":
        if not allow_wildcard:
            raise UrlRejected(f"wildcards are not allowed here: {raw!r}")
        kind = "wildcard"
        labels = labels[1:]
        if not labels:
            raise UrlRejected("bare '*' is not a valid host")

    for label in labels:
        if "*" in label:
            raise UrlRejected(
                f"'*' is only allowed as the whole first label (*.example.com): {raw!r}"
            )
        if not _LABEL_RE.match(label):
            raise UrlRejected(f"invalid hostname label {label!r} in {raw!r}")
        if label.startswith("xn--"):
            try:
                label.encode("ascii").decode("idna")
            except UnicodeError as exc:
                raise UrlRejected(f"invalid punycode label {label!r} in {raw!r}") from exc

    return Host(value=".".join(labels), kind=kind)


def parse_url(url: str) -> ParsedUrl:
    """Parse an absolute http(s) URL strictly. Raises UrlRejected on anything ambiguous."""
    if not isinstance(url, str) or not url:
        raise UrlRejected("empty URL")
    if _FORBIDDEN_CHARS_RE.search(url):
        raise UrlRejected("URL contains whitespace, control characters or backslashes")
    if not url.isascii():
        raise UrlRejected("URL contains non-ASCII characters; percent-encode them or use punycode")

    match = _SCHEME_RE.match(url)
    if not match:
        raise UrlRejected("URL must be absolute and start with http:// or https://")
    scheme = match.group(1).lower()
    if scheme not in DEFAULT_PORTS:
        raise UrlRejected(f"unsupported scheme {scheme!r} (only http and https)")

    rest = url[match.end() :]
    end = min(
        (i for i in (rest.find("/"), rest.find("?"), rest.find("#")) if i >= 0), default=len(rest)
    )
    authority, remainder = rest[:end], rest[end:]
    if not authority:
        raise UrlRejected("URL has no host")
    if "@" in authority:
        raise UrlRejected("userinfo (user@host) in URLs is not allowed")

    if authority.startswith("["):
        close = authority.find("]")
        if close < 0:
            raise UrlRejected("unterminated IPv6 literal")
        host_text, port_text = authority[: close + 1], authority[close + 1 :]
        if port_text and not port_text.startswith(":"):
            raise UrlRejected(f"unexpected characters after IPv6 literal: {port_text!r}")
        port_text = port_text[1:] if port_text else None
    elif authority.count(":") > 1:
        raise UrlRejected("IPv6 addresses must be in brackets")
    elif ":" in authority:
        host_text, port_text = authority.split(":", 1)
    else:
        host_text, port_text = authority, None

    host = parse_host(host_text)
    if port_text is None:
        port = DEFAULT_PORTS[scheme]
    else:
        if not _PORT_RE.match(port_text) or not 1 <= int(port_text) <= 65535:
            raise UrlRejected(f"invalid port {port_text!r}")
        port = int(port_text)

    remainder = remainder.split("#", 1)[0]  # fragments are never sent to the server
    path, _, query = remainder.partition("?")
    path = path or "/"
    return ParsedUrl(
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=query,
        _candidates=path_variants(path),
    )


def remove_dot_segments(path: str) -> str:
    """RFC 3986 section 5.2.4."""
    output: list[str] = []
    for segment in path.split("/")[1:] if path.startswith("/") else path.split("/"):
        if segment == "..":
            if output:
                output.pop()
        elif segment != ".":
            output.append(segment)
    result = "/" + "/".join(output)
    if path.endswith(("/.", "/..")) and not result.endswith("/"):
        result += "/"
    return result


def _collapse_slashes(path: str) -> str:
    return re.sub(r"/{2,}", "/", path)


def path_variants(path: str) -> tuple[str, ...]:
    """All plausible server-side interpretations of a request path.

    Servers differ in whether they decode percent-escapes (including ``%2e`` and ``%2f``) before
    routing, and whether they merge repeated slashes. Out-of-scope checks block if *any* variant
    matches; in-scope checks require *every* variant to match.
    """
    if not path.startswith("/"):
        path = "/" + path
    dots_decoded = re.sub(r"%2[eE]", ".", path)
    fully_decoded = unquote(path)
    variants = {
        remove_dot_segments(p)
        for base in (path, dots_decoded, fully_decoded)
        for p in (base, _collapse_slashes(base))
    }
    return tuple(sorted(variants))


def path_has_prefix(path: str, prefix: str, *, casefold: bool = False) -> bool:
    """Segment-boundary prefix match: ``/api`` and ``/api/`` match ``/api`` and ``/api/x``,
    never ``/apiv2``."""
    if casefold:
        path, prefix = path.casefold(), prefix.casefold()
    base = prefix.rstrip("/")
    if not base:
        return True
    return path == base or path.startswith(base + "/")
