"""Shaping data for agent context: size caps, untrusted-content wrapping, secret redaction.

Everything that came from the target is wrapped as::

    <target_data flow="12" part="response" trust="untrusted">...</target_data>

Delimiters inside the content are escaped so the target cannot close the block early. Truncation
markers are written *outside* the block, so they are Redloom's words, not the target's.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from redloom.hygiene import REDACTED, provider_secrets, redact

__all__ = ["REDACTED", "provider_secrets", "redact"]

MAX_BODY_CHARS = 8000
MAX_HEADER_COUNT = 50
MAX_HEADER_VALUE_CHARS = 512
MAX_URL_CHARS = 300

_DELIM = re.compile(r"<(/?)(target_data)", re.IGNORECASE)


def truncate(text: str, limit: int) -> tuple[str, int]:
    """Return (text cut to ``limit`` chars, number of chars removed)."""
    if len(text) <= limit:
        return text, 0
    return text[:limit], len(text) - limit


def decode_body(body: bytes | None) -> tuple[str, bool]:
    """Body as text, or a placeholder for binary content. Returns (text, is_binary)."""
    if not body:
        return "", False
    sample = body[:2048]
    if b"\x00" in sample:
        return "", True
    text = body.decode("utf-8", errors="replace")
    if text.count("�") > max(8, len(sample) // 20):
        return "", True
    return text, False


def wrap(content: str, *, flow: int | None, part: str) -> str:
    escaped = _DELIM.sub(lambda m: f"&lt;{m[1]}{m[2]}", content)
    flow_attr = f' flow="{flow}"' if flow is not None else ""
    return f'<target_data{flow_attr} part="{part}" trust="untrusted">\n{escaped}\n</target_data>'


def render_message(
    *,
    first_line: str,
    headers: Iterable[tuple[str, str]],
    body: bytes | None,
    original_size: int | None,
    flow: int | None,
    part: str,
    secrets: Iterable[str],
    max_body_chars: int = MAX_BODY_CHARS,
) -> str:
    """One HTTP message, capped and wrapped, with truncation notes outside the wrapper."""
    secrets = tuple(secrets)
    notes: list[str] = []
    lines = [first_line]
    header_list = list(headers)
    for name, value in header_list[:MAX_HEADER_COUNT]:
        value, cut = truncate(value, MAX_HEADER_VALUE_CHARS)
        lines.append(f"{name}: {value}" + (f" [... {cut} more chars]" if cut else ""))
    if len(header_list) > MAX_HEADER_COUNT:
        notes.append(f"[truncated: {len(header_list) - MAX_HEADER_COUNT} more headers not shown]")
    text, binary = decode_body(body)
    stored = len(body or b"")
    size = original_size if original_size is not None else stored
    if binary:
        notes.append(f"[binary body, {size} bytes, not shown]")
        text = ""
    else:
        text, cut = truncate(text, max_body_chars)
        if cut:
            notes.append(f"[truncated: body cut to {max_body_chars} chars, {cut} more not shown]")
    if size > stored:
        notes.append(f"[truncated in flows.db: {size} bytes sent, {stored} stored]")
    content = "\n".join(lines) + ("\n\n" + text if text else "")
    out = wrap(redact(content, secrets), flow=flow, part=part)
    return "\n".join([out, *notes])


def cap_url(url: str) -> str:
    text, cut = truncate(url, MAX_URL_CHARS)
    return text + (f"...[+{cut} chars]" if cut else "")
