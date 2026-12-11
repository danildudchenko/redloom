"""The one choke point every agent tool result passes through before it reaches a model.

``frame_tool_output`` does, in this order, with no switch to turn any step off:

  1. serialise the result (JSON for structured results);
  2. redact LLM provider keys;
  3. neutralise anything that looks like a Redloom frame marker, including case, full-width,
     homoglyph and zero-width-joined lookalikes, so target data cannot fake a boundary;
  4. cap the size; the full (redacted) text is spilled to ``<run>/spill/`` with owner-only
     permissions and the result carries a pointer to it;
  5. frame the result between BEGIN/END markers that carry a fresh random nonce.

Redloom's own notes (truncation, spill pointer) are written *after* the END marker, so they are
never inside the untrusted block. ``unwrap`` checks a framed result against the nonce it was
issued with; a nonce from one result does not validate another.
"""

from __future__ import annotations

import json
import os
import re
import secrets as pysecrets
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from redloom.hygiene import redact, restrict_to_user

MAX_TOOL_OUTPUT_CHARS = 16_000
SPILL_DIRNAME = "spill"
MARKER_WORD = "REDLOOM_UNTRUSTED"
FORGED = "[forged-marker-removed]"
_NONCE = re.compile(r"^[0-9a-f]{32}$")
_TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

# Lookalikes for the letters of the marker word (Cyrillic / Greek homoglyphs).
_HOMOGLYPHS = {
    "E": "\u0415\u0435\u0395\u03b5",
    "O": "\u041e\u043e\u039f\u03bf0",
    "M": "\u041c\u043c\u039c",
    "N": "\u039d",
    "T": "\u0422\u0442\u03a4",
    "S": "\u0405\u0455",
}
# Invisible / formatting characters that could be slipped between the letters of a marker.
_INVISIBLE = "[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]*"
_SEPARATORS = "[_\\-\\s.\uff3f\uff0d]?"


def _letter(c: str) -> str:
    variants = {c, c.lower(), chr(ord(c) + 0xFEE0), chr(ord(c.lower()) + 0xFEE0)}
    variants |= set(_HOMOGLYPHS.get(c, ""))
    return "[" + "".join(re.escape(v) for v in sorted(variants)) + "]"


def _marker_pattern() -> re.Pattern[str]:
    parts = []
    for c in MARKER_WORD:
        if c == "_":
            parts.append(_SEPARATORS + _INVISIBLE)
        else:
            parts.append(_letter(c) + _INVISIBLE)
    return re.compile("".join(parts))


_MARKER = _marker_pattern()


class FrameError(ValueError):
    """A framed result does not match the nonce it was issued with."""


@dataclass(frozen=True)
class FramedResult:
    tool: str
    nonce: str
    text: str  # what the model sees
    is_error: bool
    truncated: bool
    spill_path: Path | None  # full output, when truncated


def neutralise(text: str) -> str:
    """Remove anything that reads like a frame marker. Applied to all content before framing."""
    return _MARKER.sub(FORGED, text)


def _serialise(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    return json.dumps(payload, indent=1, ensure_ascii=False, default=str)


def _spill(run_dir: Path, tool: str, nonce: str, text: str) -> Path:
    spill_dir = run_dir / SPILL_DIRNAME
    if not spill_dir.exists():
        spill_dir.mkdir(parents=True)
        restrict_to_user(spill_dir)
    path = spill_dir / f"{tool}-{time.strftime('%Y%m%d-%H%M%S')}-{nonce[:12]}.txt"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    restrict_to_user(path)
    return path


def frame_tool_output(
    tool: str,
    payload: Any,
    *,
    run_dir: Path,
    secrets: Iterable[str],
    is_error: bool = False,
    limit: int = MAX_TOOL_OUTPUT_CHARS,
    nonce: str | None = None,
) -> FramedResult:
    """Cap, spill, redact, neutralise and frame one tool result. See the module docstring."""
    if not _TOOL_NAME.match(tool):
        tool = "invalid_tool_name"
    nonce = nonce or pysecrets.token_hex(16)
    if not _NONCE.match(nonce):
        raise ValueError("nonce must be 32 lowercase hex characters")
    text = neutralise(redact(_serialise(payload), tuple(secrets)))
    notes = []
    spill_path = None
    truncated = len(text) > limit
    if truncated:
        spill_path = _spill(Path(run_dir), tool, nonce, text)
        rel = spill_path.relative_to(Path(run_dir)).as_posix()
        notes.append(
            f"[redloom: output cut to {limit} of {len(text)} chars; "
            f"full output saved to {rel} in the run directory]"
        )
        text = text[:limit]
    status = "error" if is_error else "ok"
    framed = (
        f"<<{MARKER_WORD}_BEGIN tool={tool} status={status} nonce={nonce}>>\n"
        f"{text}\n"
        f"<<{MARKER_WORD}_END nonce={nonce}>>"
    )
    if notes:
        framed += "\n" + "\n".join(notes)
    return FramedResult(tool, nonce, framed, is_error, truncated, spill_path)


def unwrap(framed: str, nonce: str) -> str:
    """The content of a framed result, if and only if it was framed with ``nonce``."""
    if not _NONCE.match(nonce):
        raise FrameError("invalid nonce")
    head, sep, rest = framed.partition("\n")
    begin = re.fullmatch(
        rf"<<{MARKER_WORD}_BEGIN tool=[a-z0-9_]+ status=(ok|error) nonce=([0-9a-f]{{32}})>>", head
    )
    if not sep or begin is None or begin[2] != nonce:
        raise FrameError("result was not framed with this nonce")
    end = f"\n<<{MARKER_WORD}_END nonce={nonce}>>"
    if rest.count(end.strip()) != 1 or end not in "\n" + rest:
        raise FrameError("missing or repeated end marker")
    body, _, _ = ("\n" + rest).partition(end)
    body = body[1:]
    if _MARKER.search(body):
        raise FrameError("marker inside framed content")
    return body
