"""Findings and the rules that decide when one counts as verified. No LLM is involved here.

Proof levels:
  0  claim only: a hypothesis, no supporting traffic
  1  response difference: the target behaves differently (status, length, timing, error)
  2  structural manipulation: the input demonstrably changes how the target parses or executes
     the request (e.g. a query or template structure changes), without extracted data
  3  data actually extracted: the response contains data the tester should not have obtained
  4  critical impact: e.g. account takeover or access across tenants, shown in traffic

Rules enforced in code:
  * ``verified`` (and ``reported``) need proof level 3+, at least one traffic ref with role
    ``proof``, and at least one evidence quote; every quote must be found verbatim
    (whitespace-normalised, after gzip/deflate decoding) in the response body of the ref it cites.
  * Anything unreadable (missing or altered evidence, unknown encoding, undecodable text) fails.
  * The bound evidence is versioned. If refs, quotes or stored bodies change after verification,
    the finding drops back to ``candidate``.
  * The dedupe fingerprint is SHA-256 over normalised bug class, asset, endpoint and parameter;
    there is no fingerprint if any of them is missing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from enum import IntEnum
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from redloom.evidence.cvss import score as cvss_score
from redloom.evidence.cvss import validate_vector
from redloom.evidence.store import EvidenceError, EvidenceStore, body_text, decode_content

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Status = Literal["lead", "candidate", "verified", "rejected", "reported"]
Role = Literal["baseline", "proof", "verification", "supporting"]
VERIFIED_STATES = ("verified", "reported")
MIN_QUOTE_CHARS = 4
_WS = re.compile(r"\s+")


class ProofLevel(IntEnum):
    CLAIM = 0
    RESPONSE_DIFFERENCE = 1
    STRUCTURAL_MANIPULATION = 2
    DATA_EXTRACTED = 3
    CRITICAL_IMPACT = 4


class VerificationError(ValueError):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TrafficRef(_Model):
    flow_id: int = Field(ge=1)
    role: Role
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")  # stored response body (as recorded)
    content_encoding: str | None = None
    content_type: str | None = None
    status: int | None = None
    method: str | None = None
    url: str | None = None
    truncated: bool = False


class EvidenceQuote(_Model):
    flow_id: int = Field(ge=1)
    text: Text

    @field_validator("text")
    @classmethod
    def _long_enough(cls, value: str) -> str:
        if len(normalise_ws(value)) < MIN_QUOTE_CHARS:
            raise ValueError(f"a quote needs at least {MIN_QUOTE_CHARS} characters")
        return value


class Finding(_Model):
    id: str = Field(pattern=r"^F-\d{4,}$")
    bug_class: Text
    title: Text
    asset: Text
    endpoint: Text
    parameter: str | None = None  # None = unknown (no fingerprint); "-" = not parameter-specific
    proof_level: ProofLevel = ProofLevel.CLAIM
    cvss_vector: str | None = None
    status: Status = "lead"
    refs: list[TrafficRef] = Field(default_factory=list)
    quotes: list[EvidenceQuote] = Field(default_factory=list)
    counterevidence: list[Text] = Field(default_factory=list)
    evidence_version: str | None = None
    invalidated: str | None = None  # why a verified finding dropped back to candidate

    @field_validator("cvss_vector")
    @classmethod
    def _cvss(cls, value: str | None) -> str | None:
        return None if value is None else validate_vector(value)

    @model_validator(mode="after")
    def _structure(self) -> Finding:
        keys = [(r.flow_id, r.role) for r in self.refs]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate traffic ref (same flow and role)")
        bound = {r.flow_id for r in self.refs}
        for quote in self.quotes:
            if quote.flow_id not in bound:
                raise ValueError(f"quote cites flow {quote.flow_id}, which is not a bound ref")
        if self.status in VERIFIED_STATES:
            problems = structural_problems(self)
            if self.evidence_version is None:
                problems.append("no evidence version")
            elif self.evidence_version != evidence_version(self):
                problems.append("evidence changed since verification")
            if problems:
                raise ValueError(f"status {self.status!r} not allowed: " + "; ".join(problems))
        return self

    @property
    def fingerprint(self) -> str | None:
        return fingerprint(self.bug_class, self.asset, self.endpoint, self.parameter)

    @property
    def cvss_score(self) -> float | None:
        return None if self.cvss_vector is None else cvss_score(self.cvss_vector)


# --------------------------------------------------------------------------- rules


def normalise_ws(text: str) -> str:
    return _WS.sub(" ", text).strip()


def structural_problems(finding: Finding) -> list[str]:
    problems = []
    if finding.proof_level < ProofLevel.DATA_EXTRACTED:
        problems.append(f"proof level {int(finding.proof_level)} < 3")
    if not any(r.role == "proof" for r in finding.refs):
        problems.append("no traffic ref with role 'proof'")
    if not finding.quotes:
        problems.append("no evidence quotes")
    return problems


def evidence_version(finding: Finding) -> str:
    """Hash over exactly what verification looked at: refs (with body hashes) and quotes."""
    material = {
        "refs": sorted(
            [r.flow_id, r.role, r.sha256, r.content_encoding or ""] for r in finding.refs
        ),
        "quotes": sorted([q.flow_id, normalise_ws(q.text)] for q in finding.quotes),
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def quote_problems(finding: Finding, evidence: EvidenceStore) -> list[str]:
    """Every quote must appear verbatim (whitespace-normalised) in its ref's decoded body."""
    problems = []
    texts: dict[int, str] = {}
    for ref in finding.refs:
        try:
            raw = evidence.get(ref.sha256)
            decoded = decode_content(raw, ref.content_encoding)
            texts.setdefault(ref.flow_id, "")
            texts[ref.flow_id] += "\n" + normalise_ws(body_text(decoded, ref.content_type))
        except EvidenceError as exc:
            problems.append(f"flow {ref.flow_id} ({ref.role}): {exc}")
    for quote in finding.quotes:
        body = texts.get(quote.flow_id)
        if body is None:
            continue  # already reported as unreadable
        if normalise_ws(quote.text) not in body:
            problems.append(f"quote not found in flow {quote.flow_id}: {quote.text[:60]!r}")
    return problems


def verification_problems(finding: Finding, evidence: EvidenceStore) -> list[str]:
    return structural_problems(finding) + quote_problems(finding, evidence)


# --------------------------------------------------------------------------- fingerprint

_METHOD = re.compile(r"^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE)\s+", re.IGNORECASE)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.strip().lower()).strip("-")


def _norm_asset(asset: str) -> str:
    asset = asset.strip().lower().rstrip("/")
    for scheme, port in (("https://", ":443"), ("http://", ":80")):
        if asset.startswith(scheme) and asset.endswith(port):
            asset = asset[: -len(port)]
    return asset


def _norm_endpoint(endpoint: str) -> str:
    endpoint = endpoint.strip()
    method = ""
    if m := _METHOD.match(endpoint):
        method, endpoint = m[1].upper() + " ", endpoint[m.end() :]
    path = re.split(r"[?#]", endpoint, maxsplit=1)[0]
    segments = []
    for seg in path.split("/"):
        if not seg:
            continue
        if seg.isdigit():
            seg = "{n}"
        elif _UUID.match(seg):
            seg = "{uuid}"
        elif re.fullmatch(r"[0-9a-fA-F]{16,}", seg):
            seg = "{hex}"
        segments.append(seg)
    return method + "/" + "/".join(segments)


def fingerprint(
    bug_class: str | None, asset: str | None, endpoint: str | None, parameter: str | None
) -> str | None:
    parts = [bug_class, asset, endpoint, parameter]
    if any(p is None or not str(p).strip() for p in parts):
        return None
    material = "\n".join(
        [
            _slug(bug_class or ""),
            _norm_asset(asset or ""),
            _norm_endpoint(endpoint or ""),
            (parameter or "").strip().lower(),
        ]
    )
    return hashlib.sha256(material.encode()).hexdigest()


# --------------------------------------------------------------------------- ledger


class FindingsLedger:
    """``<run>/findings/findings.json`` plus the run's evidence store."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = Path(run_dir)
        self.path = self.run_dir / "findings" / "findings.json"
        self.evidence = EvidenceStore(self.run_dir / "evidence")

    def load(self) -> list[Finding]:
        if not self.path.exists():
            return []
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        return [Finding.model_validate(item) for item in raw]

    def _save(self, findings: list[Finding]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        data = [f.model_dump(mode="json") for f in findings]
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def get(self, finding_id: str) -> Finding:
        for finding in self.load():
            if finding.id == finding_id:
                return finding
        raise KeyError(finding_id)

    def add(self, **fields: Any) -> Finding:
        findings = self.load()
        if fields.get("status", "lead") not in ("lead", "candidate"):
            raise ValueError("new findings start as 'lead' or 'candidate'; use verify()")
        number = max((int(f.id[2:]) for f in findings), default=0) + 1
        finding = Finding(id=f"F-{number:04d}", **fields)
        self._save([*findings, finding])
        return finding

    def update(self, finding_id: str, **changes: Any) -> Finding:
        """Change fields. Changing the evidence of a verified finding drops it to candidate."""
        if changes.get("status") in VERIFIED_STATES or "evidence_version" in changes:
            raise ValueError("use verify() to mark a finding verified")
        findings = self.load()
        index = next((i for i, f in enumerate(findings) if f.id == finding_id), None)
        if index is None:
            raise KeyError(finding_id)
        old = findings[index]
        data = old.model_dump() | changes
        if old.status in VERIFIED_STATES:
            probe = Finding.model_validate(data | {"status": "candidate", "evidence_version": None})
            if evidence_version(probe) != old.evidence_version:
                data |= {"status": "candidate", "evidence_version": None}
                data["invalidated"] = "bound evidence changed after verification"
        new = Finding.model_validate(data)
        findings[index] = new
        self._save(findings)
        return new

    def bind(self, finding_id: str, ref: TrafficRef) -> Finding:
        finding = self.get(finding_id)
        return self.update(finding_id, refs=[*finding.refs, ref])

    def verify(self, finding_id: str) -> Finding:
        finding = self.get(finding_id)
        problems = verification_problems(finding, self.evidence)
        if problems:
            raise VerificationError(problems)
        findings = self.load()
        verified = Finding.model_validate(
            finding.model_dump()
            | {"status": "verified", "evidence_version": evidence_version(finding)}
            | {"invalidated": None}
        )
        self._save([verified if f.id == finding_id else f for f in findings])
        return verified

    def revalidate(self) -> list[tuple[str, list[str]]]:
        """Re-check every verified finding against stored evidence; downgrade failures."""
        findings = self.load()
        downgraded = []
        out = []
        for finding in findings:
            if finding.status in VERIFIED_STATES:
                problems = verification_problems(finding, self.evidence)
                if problems:
                    downgraded.append((finding.id, problems))
                    finding = Finding.model_validate(
                        finding.model_dump()
                        | {"status": "candidate", "evidence_version": None}
                        | {"invalidated": "; ".join(problems)}
                    )
            out.append(finding)
        if downgraded:
            self._save(out)
        return downgraded


def bind_flow(flows: Any, evidence: EvidenceStore, flow_id: int, role: Role) -> TrafficRef:
    """Copy a recorded response body from flows.db into the evidence store; return the ref."""
    row = flows.get(int(flow_id))
    if row is None:
        raise ValueError(f"no recorded flow {flow_id}")
    if row["blocked"] or row["status"] is None:
        raise ValueError(f"flow {flow_id} has no response from the target")
    headers = {k.lower(): v for k, v in json.loads(row["response_headers"] or "[]")}
    digest = evidence.put(row["response_body"] or b"")
    return TrafficRef(
        flow_id=row["id"],
        role=role,
        sha256=digest,
        content_encoding=headers.get("content-encoding"),
        content_type=headers.get("content-type"),
        status=row["status"],
        method=row["method"],
        url=row["url"],
        truncated=bool(row["truncated"]),
    )
