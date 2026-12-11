"""CVSS v4.0 vector validation.

Only the vector string is validated (metric names, allowed values, order, mandatory base metrics).
The numeric score is NOT computed: CVSS 4.0 scoring needs the specification's macro-vector lookup
table and its interpolation rules, which is a sizeable piece of work to get exactly right. Until
that lands (roadmap M7), ``score`` stays empty and reports show the vector.
"""

from __future__ import annotations

PREFIX = "CVSS:4.0"

# (metric, allowed values) in the order the specification lists them.
BASE = [
    ("AV", "NALP"),
    ("AC", "LH"),
    ("AT", "NP"),
    ("PR", "NLH"),
    ("UI", "NPA"),
    ("VC", "HLN"),
    ("VI", "HLN"),
    ("VA", "HLN"),
    ("SC", "HLN"),
    ("SI", "HLN"),
    ("SA", "HLN"),
]
OPTIONAL = [
    ("E", ["X", "A", "P", "U"]),
    ("CR", ["X", "H", "M", "L"]),
    ("IR", ["X", "H", "M", "L"]),
    ("AR", ["X", "H", "M", "L"]),
    ("MAV", ["X", "N", "A", "L", "P"]),
    ("MAC", ["X", "L", "H"]),
    ("MAT", ["X", "N", "P"]),
    ("MPR", ["X", "N", "L", "H"]),
    ("MUI", ["X", "N", "P", "A"]),
    ("MVC", ["X", "H", "L", "N"]),
    ("MVI", ["X", "H", "L", "N"]),
    ("MVA", ["X", "H", "L", "N"]),
    ("MSC", ["X", "H", "L", "N"]),
    ("MSI", ["X", "S", "H", "L", "N"]),
    ("MSA", ["X", "S", "H", "L", "N"]),
    ("S", ["X", "N", "P"]),
    ("AU", ["X", "N", "Y"]),
    ("R", ["X", "A", "U", "I"]),
    ("V", ["X", "D", "C"]),
    ("RE", ["X", "L", "M", "H"]),
    ("U", ["X", "Clear", "Green", "Amber", "Red"]),
]
_ORDER = [m for m, _ in BASE] + [m for m, _ in OPTIONAL]
_ALLOWED = {m: list(v) for m, v in BASE} | dict(OPTIONAL)


def validate_vector(vector: str) -> str:
    """Return the vector unchanged if valid; raise ValueError explaining the first problem."""
    parts = vector.split("/")
    if parts[0] != PREFIX:
        raise ValueError(f"CVSS vector must start with {PREFIX!r}")
    seen: dict[str, str] = {}
    last = -1
    for part in parts[1:]:
        metric, sep, value = part.partition(":")
        if not sep or metric not in _ALLOWED:
            raise ValueError(f"unknown CVSS 4.0 metric {part!r}")
        if metric in seen:
            raise ValueError(f"metric {metric} appears twice")
        if value not in _ALLOWED[metric]:
            raise ValueError(f"{metric}:{value} is not allowed; use one of {_ALLOWED[metric]}")
        index = _ORDER.index(metric)
        if index < last:
            raise ValueError(f"metric {metric} is out of order")
        last = index
        seen[metric] = value
    missing = [m for m, _ in BASE if m not in seen]
    if missing:
        raise ValueError(f"missing base metrics: {', '.join(missing)}")
    return vector


def score(vector: str) -> float | None:
    """Not implemented (see module docstring): always None for now."""
    validate_vector(vector)
    return None
