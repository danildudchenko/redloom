"""Content-addressed evidence store: ``<run>/evidence/sha256/<hex>``.

Response bodies bound to findings are copied here from flows.db, named by their SHA-256, so the
same body is stored once and any change to a stored file is detectable. Reads re-hash the file and
fail closed on a mismatch.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import re
import zlib
from pathlib import Path

_HEX = re.compile(r"^[0-9a-f]{64}$")
MAX_DECODED_BYTES = 16 * 1024 * 1024  # decompression bomb guard


class EvidenceError(Exception):
    """Evidence is missing, altered or unreadable. Callers treat this as a failed check."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceStore:
    def __init__(self, root: Path, *, flat: bool = False) -> None:
        """``flat``: files directly under ``root`` (the layout inside an exported bundle)."""
        self.root = Path(root)
        self.flat = flat

    def _path(self, digest: str) -> Path:
        if not _HEX.match(digest):
            raise EvidenceError(f"invalid evidence hash {digest!r}")
        return self.root / digest if self.flat else self.root / "sha256" / digest

    def put(self, data: bytes) -> str:
        digest = sha256_hex(data)
        path = self._path(digest)
        if path.exists():
            return digest  # deduplicated
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{digest}.{os.getpid()}.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, path)
        return digest

    def get(self, digest: str) -> bytes:
        path = self._path(digest)
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise EvidenceError(f"evidence {digest[:12]} is missing") from exc
        if sha256_hex(data) != digest:
            raise EvidenceError(f"evidence {digest[:12]} was altered (hash mismatch)")
        return data

    def has(self, digest: str) -> bool:
        return self._path(digest).is_file()


def _inflate(data: bytes) -> bytes:
    try:
        return zlib.decompress(data)
    except zlib.error:
        return zlib.decompress(data, -zlib.MAX_WBITS)  # raw deflate, as some servers send


def decode_content(body: bytes, content_encoding: str | None) -> bytes:
    """Undo Content-Encoding (gzip, deflate, identity). Anything else fails closed."""
    codings = [c.strip().lower() for c in (content_encoding or "").split(",") if c.strip()]
    for coding in reversed(codings):
        try:
            if coding in ("gzip", "x-gzip"):
                body = gzip.decompress(body)
            elif coding == "deflate":
                body = _inflate(body)
            elif coding != "identity":
                raise EvidenceError(f"unsupported content-encoding {coding!r}")
        except (OSError, EOFError, zlib.error) as exc:
            raise EvidenceError(f"cannot decode {coding} body: {exc}") from exc
        if len(body) > MAX_DECODED_BYTES:
            raise EvidenceError("decoded body is too large")
    return body


def body_text(body: bytes, content_type: str | None) -> str:
    """Decoded body as text: UTF-8, or the declared charset. Undecodable fails closed."""
    charsets = ["utf-8"]
    if content_type and (m := re.search(r"charset=\"?([A-Za-z0-9._-]+)", content_type)):
        charsets.insert(0, m[1])
    for charset in charsets:
        try:
            return body.decode(charset)
        except (UnicodeDecodeError, LookupError):
            continue
    raise EvidenceError("body is not readable text")
