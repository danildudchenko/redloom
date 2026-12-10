# Redloom

**Self-hosted, multi-agent assistant for authorized web application and API penetration testing.**

Redloom runs a team of LLM agents against **one authorized target at a time**, for the pentester running it. The agents hunt automatically. You can steer them at any moment, and everything they find streams into a queue: **verified findings** with proof, and **leads** for you to follow up. Verified findings are written up as report-ready entries.

> **Status: pre-alpha.** Redloom does not test targets yet. What works today is the safety foundation: the scope file gate, the URL scope matcher, and the kill switch. See [What works today](#what-works-today) and [docs/roadmap.md](docs/roadmap.md).

## Authorized use only

Redloom is for security testing **you are explicitly authorized to perform**: a signed engagement, your own systems, or an intentionally vulnerable lab. It refuses to start without a valid scope file that records that authorization. Scope is checked in code by a strict matcher; blocking at the proxy arrives in the next milestone. You are responsible for staying within your authorization and the law. See [SECURITY.md](SECURITY.md#responsible-use).

Redloom is not, and will not become, a tool for malware, evasion, persistence, credential theft from end users, or attacking anyone who has not authorized the test.

## What works today

- **Scope gate:** `redloom run --scope <file>` refuses to start unless the scope file is valid (authorization note and dates, no over-broad entries, production safety rules). The agent engine itself is not built yet, so a valid scope currently ends with "not implemented".
- **Scope tools:**
  - `redloom scope validate <scope.yaml>`: prints VALID, or every refusal reason.
  - `redloom scope check <scope.yaml> <url> [--resolved-ip IP]`: prints ALLOWED or BLOCKED with the matching rule or reason. Hardened against userinfo, IP-encoding, IDN lookalike, trailing-dot, path-traversal and subdomain tricks.
- **Kill switch primitive:** `redloom kill <run-id>` or `--run-dir <dir>`.
- **Config:** `redloom config [--json]`.

**Next:** M3, the mitmproxy addon (flow recording, scope blocking at the proxy, kill switch and pacing in the proxy, agent proxy tools). Then Burp upstream mode, LLM providers, agents, hybrid CLI, Docker sandbox and CI.

## Who it is for

Professional pentesters and AppSec engineers doing web and API assessments, who want agents to grind through coverage while they focus on the interesting parts. It is a personal, self-hosted tool: no SaaS, no cloud backend, no telemetry.

## Planned features (stage 1)

- **Full auto plus hybrid mode.** Agents hunt on their own. You can inject commands at any time ("hunt on /api/orders", "look deeper at this request"), and the context carries over.
- **Findings and leads queue.** Confirmed findings arrive with bound evidence. Leads are things worth a human look.
- **Evidence-bound verification.** A finding counts as verified only when a separate verifier replays it, and verbatim quotes from the recorded response support it.
- **Built-in interception proxy** (mitmproxy). Every agent request is recorded, tagged with the agent and task that sent it, and replayable. Optional chaining into your own Burp.
- **Scope enforced in code**, plus a kill switch, rate limiting, request budgets and approval gates for risky requests.
- **Your choice of LLM:** Anthropic, OpenAI, or a local OpenAI-compatible server.
- **Report-ready output:** Markdown/JSON entries with CVSS, steps, evidence and remediation.

## How Redloom differs from Strix

Redloom learns a lot from [Strix](https://github.com/usestrix/strix) (Apache-2.0), an open-source AI pentest agent. Two design choices are deliberately different. The details and sources are in [docs/research/strix.md](docs/research/strix.md).

| | Strix (upstream, read Dec 2026) | Redloom |
|---|---|---|
| **Scope** | Given to the model in the prompt (`strix/agents/prompts/scope.jinja`). Proxy scope presets filter what tools display. We found no code-level block of out-of-scope requests in the repository. | A mandatory scope file, checked in **code** by a strict, shared matcher (implemented). Blocking and logging out-of-scope requests at the proxy and tool layers is planned for M3. |
| **Runtime installs** | The system prompt permits `pip`/`apt`/`npm` installs at runtime (`strix/agents/prompts/system_prompt.jinja`). A third-party report demonstrates a target-planted fake error leading to a malicious install in v1.0.2 ([ez-lbz/strix-vul-report](https://github.com/ez-lbz/strix-vul-report)). | Planned: a **pinned tool set** with no package installs or generic shell at runtime. Target content is labelled as untrusted data in agent context. The sandbox runs as non-root without sudo. |

## Architecture

```mermaid
flowchart LR
    U[Pentester] <--> CLI[CLI / TUI<br/>queue + commands]
    CLI --> ORCH[Orchestrator<br/>planner]
    ORCH --> RECON[Recon]
    ORCH --> HUNT[Hunters]
    ORCH --> VER[Verifier /<br/>retester]
    ORCH --> REP[Reporter]
    RECON & HUNT & VER --> TOOLS[Pinned tools<br/>+ scope pre-check]
    TOOLS --> PROXY[mitmproxy + Redloom addon<br/>scope · kill switch · pacing ·<br/>approvals · recording]
    PROXY -- in scope only --> T[Authorized target]
    PROXY -. optional .-> BURP[Your Burp]
    PROXY --> DB[(flows + findings<br/>SQLite)]
    VER --> DB
    REP --> R[Report entries]
```

Details: [docs/architecture.md](docs/architecture.md).

## Quickstart

What works today:

```bash
uv sync
uv run redloom scope validate examples/scope.example.yaml
uv run redloom scope check examples/scope.example.yaml http://localhost:3000/
uv run pytest
```

Planned flow once the engine lands:

```bash
cp .env.example .env                              # add your LLM key
cp examples/scope.example.yaml scope.local.yaml   # edit for your target
redloom run --scope scope.local.yaml
```

To try it safely, point it at a local [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) container that you run yourself.

## Documentation

- [Architecture](docs/architecture.md)
- [Roadmap](docs/roadmap.md)
- [Scope file format](docs/scope-file.md)
- Research: [Strix](docs/research/strix.md) · [ARTEX design notes](docs/research/artex-design-notes.md) · [Comparison](docs/research/comparison.md) · [Interceptor choice](docs/research/interceptor.md)

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attributions.
