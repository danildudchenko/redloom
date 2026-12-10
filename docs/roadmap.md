# Roadmap

Stage 1 is agreed in scope (web apps and APIs, one target, one pentester). **Stages 2 and 3 are proposals** for the owner to confirm, reorder or cut.

All live testing during development targets **only local, intentionally vulnerable apps started by the developer** (for example OWASP Juice Shop in Docker), never third-party hosts.

## Stage 1: web + API MVP

Each milestone ships on its own small branch with tests. Each later milestone builds on the previous ones.

| # | Milestone | Branch | Exit criteria |
|---|---|---|---|
| M1 | Package skeleton (done) | `feat/skeleton` | `uv sync` works. `redloom --version` and `redloom --help` work. Config loads from `redloom.toml` plus env. Structured logging. pytest and ruff pass. |
| M2 | Scope (done) | `feat/scope` | Loader and validator implement every refusal condition in [scope-file.md](scope-file.md), with a test for each. The matcher has table-driven tests: segment boundaries, wildcard vs apex, ports, IDNA, out-of-scope precedence, userinfo, IPs and CIDR. `redloom run` without scope exits non-zero. A kill-switch primitive (flag, file trigger, CLI) is tested. |
| M3 | Proxy (done) | `feat/proxy` | mitmproxy addon in place. Flows are stored in SQLite with agent/task tags, and the tag headers are **proven absent upstream** (test with a local echo server). Out-of-scope requests are blocked and logged. Kill switch blocks within 1 s. Noise governor (rate, concurrency, budget). Approval hold/resume/timeout. Local control API with a token. Agent proxy tools (`list_requests`, `view_request`, `replay_request`, `send_request`, `sitemap`, `scope_rules`) are tested against a local echo server. |
| M4 | Burp upstream mode | `feat/burp-upstream` | Config option and docs, including Burp CA trust and the documented `ssl_insecure` alternative. Tested against a local upstream mitmproxy standing in for Burp. Scope is still enforced before upstream. |
| M5 | LLM providers | `feat/llm` | `Provider` interface with Anthropic and OpenAI(-compatible) adapters and an optional LiteLLM extra. Role → model config. Usage metering. Tests use recorded/fake responses (no network in CI). |
| M6 | Agent skeleton | `feat/agents` | Own asyncio loop. Orchestrator, a recon agent and a verifier stub. Task queue, asset graph and findings/leads queue in `run.db`. Budgets with graded warnings. Untrusted-content wrapping with delimiter escaping, tested with injection fixtures. Safety-note broadcast. End-to-end test with a scripted fake LLM against a local test app. |
| M7 | Hybrid CLI | `feat/hybrid-cli` | Live findings, leads, approvals and budget view. Command injection (`/hunt`, `/deeper`, `/approve`, `/kill`, free text) reaches the planner and persists. `redloom resume`. |
| M8 | Docker sandbox | `feat/docker` | `docker compose` with `proxy` and an internal-only `engine`. mitmproxy CA trusted in the system store and the Chromium NSS db, verified by an HTTPS request from Chromium that is recorded in `flows.db`. `--disable-quic`. Non-root. A `lab` profile with Juice Shop. A test proves the engine container has no direct egress. |
| M9 | CI | `ci/github-actions` | GitHub Actions run ruff and pytest on Python 3.12 and 3.13 (Redloom requires 3.12+ so everyone gets mitmproxy 12.x). No secrets; tests use only 127.0.0.1 servers, never the internet. Pinned action SHAs. |

M3 status: done on `feat/proxy`. Addon pipeline (tags stripped and proven absent upstream, kill switch < 1 s, scope including Host header, CONNECT and resolved-IP checks with pinning, forbidden rules, approval hold/resume/timeout, rate/concurrency/budget/backoff, identification, `flows.db` with body caps and original sizes), LLM provider passthrough with metadata-only records, WebSocket upgrades scope-checked, local control API (loopback only, token, Host/Origin checks), the six agent proxy tools, pinned mitmproxy 12.x behaviours, `redloom proxy`. Deferred to later milestones: `view_request` grep/pagination, `send_request(identity=...)`, sitemap filters and asset graph (M6); kill-switch reset via `redloom resume` (M7); HTTPS interception verified end-to-end with Chromium (M8).

**Stage 1 exit criteria (proposal):**

- A full run against local Juice Shop with a real LLM produces at least 3 **verified** findings that meet the evidence-binding rules, and the leads list is reviewed by the owner.
- Zero requests to anything outside scope across the whole test suite and the demo run (checked from `flows.db` and the blocked log).
- Kill switch tested at under 1 s in Docker mode.
- README quickstart works from a clean clone.

## Stage 2 (proposal): depth and workflow

- **Hunters:** authz/IDOR using multi-identity (identities from the scope file, with automatic owner/non-owner negative controls), injection family, auth/session/JWT, mass assignment, SSRF (with a locally hosted out-of-band listener only).
- **Verifier:** full retester, re-running verified findings on demand and at end of run, plus LLM-assisted dedupe by root cause and asset.
- **Reporting:** export templates (Markdown → DOCX/PDF), CVSS calculator, client-copy stripping.
- **Auth:** login-flow identities (form, OAuth test flows) instead of static tokens.
- **Approvals:** optional LLM risk judge that can only add "ask".
- **Burp:** optional backend through PortSwigger's MCP server, network only, with an EULA note.
- **Inputs:** OpenAPI/GraphQL schema ingestion for recon.
- **UI:** context compaction for long runs, and a local web UI (bound to `127.0.0.1`, token auth).
- **Scope: public suffix list** *(planned)*. Use the Public Suffix List so wildcard entries are checked against registrable domains (for example refuse `*.co.uk` or `*.github.io` as an in-scope wildcard, and explain why). mitmproxy 12 already depends on `publicsuffix2`, but its list version needs review before relying on it.

## Stage 3 (proposal): breadth

- **Target types:** new types such as mobile app backends (API-level), GraphQL/gRPC specialisation, or thick-client HTTP backends. Owner to choose. Each needs its own scope semantics and safety review before work starts.
- **Tooling:** pinned, build-time-installed CLI tools (for example a fuzzer) exposed through narrow, scope-checked wrappers, never a generic shell.
- **Collaboration:** export and import of runs for handoff between engagements. Still single-operator; no SaaS.
