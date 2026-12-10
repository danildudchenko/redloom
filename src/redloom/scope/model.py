"""Scope file schema (format version 1). Structural validation only; semantic refusal checks
(dates, breadth, production rules, env vars) live in ``loader.py``."""

from __future__ import annotations

from datetime import date
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
HttpMethod = Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"]
Scheme = Literal["http", "https"]
Port = Annotated[int, Field(ge=1, le=65535)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _upper_methods(value: object) -> object:
    if isinstance(value, list):
        return [m.upper() if isinstance(m, str) else m for m in value]
    return value


class Authorization(_Strict):
    statement: NonEmpty
    reference: NonEmpty
    authorized_by: NonEmpty
    valid_from: date
    valid_until: date


class Engagement(_Strict):
    name: NonEmpty
    client: str | None = None
    environment: Literal["lab", "staging", "production"]
    authorization: Authorization


class TargetEntry(_Strict):
    url: NonEmpty | None = None
    host: NonEmpty | None = None
    cidr: NonEmpty | None = None
    schemes: list[Scheme] | None = None
    ports: list[Port] | None = None

    @model_validator(mode="after")
    def _exactly_one_kind(self) -> TargetEntry:
        kinds = [k for k in ("url", "host", "cidr") if getattr(self, k) is not None]
        if len(kinds) != 1:
            raise ValueError("each entry needs exactly one of 'url', 'host' or 'cidr'")
        if self.url is not None and (self.schemes is not None or self.ports is not None):
            raise ValueError(
                "'schemes'/'ports' are not allowed on 'url' entries (put them in the URL)"
            )
        if self.schemes is not None and not self.schemes:
            raise ValueError("'schemes' must not be empty when given")
        if self.ports is not None and not self.ports:
            raise ValueError("'ports' must not be empty when given")
        return self

    @property
    def kind(self) -> str:
        return "url" if self.url is not None else "host" if self.host is not None else "cidr"

    @property
    def value(self) -> str:
        return self.url or self.host or self.cidr or ""


class Targets(_Strict):
    in_scope: list[TargetEntry]
    out_of_scope: list[TargetEntry] = Field(default_factory=list)


class RateLimit(_Strict):
    requests_per_second: float = Field(default=5, gt=0, le=1000)
    burst: int = Field(default=10, ge=1)
    max_concurrency: int = Field(default=4, ge=1, le=256)


class ApprovalRequire(_Strict):
    methods: list[HttpMethod] | None = None  # None = environment default
    paths: list[NonEmpty] = Field(default_factory=list)
    max_body_bytes: int = Field(default=65536, ge=0)

    _norm = field_validator("methods", mode="before")(_upper_methods)


class Approval(_Strict):
    mode: Literal["ask", "block", "allow"] = "ask"
    timeout_seconds: int = Field(default=300, ge=1, le=86400)
    require_for: ApprovalRequire = Field(default_factory=ApprovalRequire)


class ForbiddenRule(_Strict):
    methods: list[HttpMethod] = Field(default_factory=list)
    paths: list[NonEmpty] = Field(default_factory=list)

    _norm = field_validator("methods", mode="before")(_upper_methods)

    @model_validator(mode="after")
    def _not_empty(self) -> ForbiddenRule:
        if not self.methods and not self.paths:
            raise ValueError("a forbidden rule needs 'methods', 'paths' or both")
        return self


class DnsRules(_Strict):
    # Block in-scope hostnames that resolve to loopback/private/link-local/reserved addresses
    # unless that address is itself covered by an in-scope IP or CIDR entry (DNS rebinding guard).
    block_private_resolution: bool = True


class Rules(_Strict):
    rate_limit: RateLimit = Field(default_factory=RateLimit)
    request_budget: int = Field(default=20000, ge=1)
    approval: Approval = Field(default_factory=Approval)
    forbidden: list[ForbiddenRule] = Field(default_factory=list)
    dns: DnsRules = Field(default_factory=DnsRules)


class IdentHeader(_Strict):
    name: NonEmpty
    value: NonEmpty


class Identification(_Strict):
    user_agent_suffix: NonEmpty | None = None
    header: IdentHeader | None = None


class IdentityAuth(_Strict):
    type: Literal["header", "cookie"]
    header: NonEmpty | None = None
    cookie: NonEmpty | None = None
    value_env: Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")]

    @model_validator(mode="after")
    def _name_for_type(self) -> IdentityAuth:
        if self.type == "header" and not self.header:
            raise ValueError("auth.type 'header' needs 'header' (the header name)")
        if self.type == "cookie" and not self.cookie:
            raise ValueError("auth.type 'cookie' needs 'cookie' (the cookie name)")
        return self


class Identity(_Strict):
    name: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_\-]{1,32}$")]
    role: NonEmpty
    auth: IdentityAuth


class ScopeFile(_Strict):
    version: Literal[1]
    engagement: Engagement
    targets: Targets
    rules: Rules = Field(default_factory=Rules)
    identification: Identification = Field(default_factory=Identification)
    identities: list[Identity] = Field(default_factory=list)
