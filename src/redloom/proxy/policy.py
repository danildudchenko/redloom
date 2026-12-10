"""Request policy from the scope file: forbidden rules and approval requirements.

Pure functions, no mitmproxy imports, so the same checks can run in the tool layer.

Path patterns are shell-style globs (``fnmatch``) matched against the request path without the
query string. ``*`` also matches ``/``. Matching is checked against every path interpretation
from ``ParsedUrl.path_candidates()`` and is case-insensitive, so ``/API/users/../Users/1`` or
``/api/Users%2F1`` cannot dodge a forbidden rule: when in doubt, the restrictive rule applies.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase

from redloom.scope.loader import Scope
from redloom.scope.urls import ParsedUrl


def path_matches_any(url: ParsedUrl, patterns: Iterable[str]) -> str | None:
    """Return the first pattern that matches any interpretation of the path, else None."""
    candidates = [p.casefold() for p in url.path_candidates()]
    for pattern in patterns:
        folded = pattern.casefold()
        if any(fnmatchcase(path, folded) for path in candidates):
            return pattern
    return None


@dataclass(frozen=True)
class PolicyHit:
    rule: str  # human-readable description of the rule that matched


def forbidden_hit(scope: Scope, method: str, url: ParsedUrl) -> PolicyHit | None:
    """A request matches a forbidden rule when it matches all of the rule's given conditions."""
    method = method.upper()
    for index, rule in enumerate(scope.data.rules.forbidden):
        if rule.methods and method not in rule.methods:
            continue
        pattern = None
        if rule.paths:
            pattern = path_matches_any(url, rule.paths)
            if pattern is None:
                continue
        parts = []
        if rule.methods:
            parts.append(f"method {method}")
        if pattern is not None:
            parts.append(f"path pattern {pattern!r}")
        return PolicyHit(f"rules.forbidden[{index}] ({', '.join(parts)})")
    return None


def approval_hit(scope: Scope, method: str, url: ParsedUrl, body_size: int) -> PolicyHit | None:
    """A request needs approval when it matches any listed method, any path, or is too large."""
    require = scope.data.rules.approval.require_for
    method = method.upper()
    if method in scope.approval_methods:
        return PolicyHit(f"method {method} requires approval")
    if (pattern := path_matches_any(url, require.paths)) is not None:
        return PolicyHit(f"path matches approval pattern {pattern!r}")
    if body_size > require.max_body_bytes:
        return PolicyHit(
            f"body is {body_size} bytes, over approval limit of {require.max_body_bytes}"
        )
    return None
