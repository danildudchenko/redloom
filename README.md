# Redloom

**Self-hosted, multi-agent assistant for authorized web application and API penetration testing.**

> **Status: pre-alpha.** Redloom does not test targets yet. The safety foundation is built and tested: the scope file gate, the strict URL scope matcher, the kill switch, the scope-enforcing interception proxy with its local control API, the agent proxy tools, and the M3.5 foundations (secret hygiene, one framed output path for all tool results, discovered vs approved hosts, and evidence-bound findings with an offline verifier). The LLM layer, agents and UI come next. See [Roadmap](#roadmap).

## The idea

A pentester points Redloom at **one authorized target**. A small team of LLM agents maps the app and hunts for bugs while the pentester watches and steers. Everything they find lands in one queue:

- **Leads:** something looks interesting and a human should take a look.
- **Verified findings:** a separate verifier has replayed the request, and the proof is quoted verbatim from recorded traffic. These become report-ready entries.

Three principles drive the design:

1. **Safety is enforced in code, not in prompts.** The scope file, kill switch, rate limits and approval gates sit in front of every request. The model cannot talk its way past them.
2. **The target is untrusted data.** Anything the target returns is labelled as data in agent context and never treated as instructions. Agents get a fixed, pinned tool set: no runtime package installs and no generic shell.
3. **Evidence over claims.** A finding is not "verified" because a model says so. It must be backed by recorded flows that a fresh-context verifier can replay.

## Authorized use only

Redloom is for testing **you are explicitly authorized to perform**: a signed engagement, your own systems, or an intentionally vulnerable lab. It refuses to start without a valid scope file that records that authorization. You are responsible for staying within your authorization and the law. See [SECURITY.md](SECURITY.md#responsible-use).

Redloom does web app and API testing only. It is not, and will not become, a tool for malware, evasion, persistence, credential theft from end users, or attacking anyone who has not authorized the test.

## How it works

```mermaid
flowchart LR
    U[Pentester] <--> CLI[CLI<br/>queue + commands]
    CLI --> ORCH[Orchestrator<br/>planner]
    ORCH --> RECON[Recon]
    ORCH --> HUNT[Hunters]
    ORCH --> VER[Verifier]
    ORCH --> REP[Reporter]
    RECON & HUNT & VER --> TOOLS[Pinned tools<br/>proxy only]
    TOOLS --> PROXY[mitmproxy + Redloom addon<br/>scope · kill switch · pacing ·<br/>approvals · recording]
    PROXY -- in scope only --> T[Authorized target]
    PROXY -. optional .-> BURP[Your Burp]
    PROXY --> DB[(flows + findings<br/>SQLite)]
```

**1. Scope gate (built).** Every run starts from a YAML scope file. It lists in-scope and out-of-scope hosts and URLs, an authorization statement with a validity window, rate limits, a request budget, approval rules and forbidden actions. Redloom refuses to run if the file is missing, expired, too broad (for example a CIDR wider than /16) or unsafe for production (for example auto-approving risky requests). Format: [docs/scope-file.md](docs/scope-file.md).

**2. One strict matcher (built).** A single URL parser and matcher answers "is this request in scope?" for every layer. It rejects ambiguous URLs instead of guessing: userinfo, backslashes, non-canonical IPs such as `0x7f.1`, and raw Unicode hosts. It also checks several normalized forms of the path. A request is allowed only if *every* form is in scope, and out-of-scope always wins.

**3. Proxy as the choke point (built, M3).** All agent traffic goes through mitmproxy with a Redloom addon. The addon handles each request in this order:

1. strip agent tags
2. kill switch, and refuse anything carrying your LLM API key
3. scope check
4. forbidden rules
5. approval hold
6. rate and budget limits
7. add identification header
8. record to `flows.db`

Blocked requests are logged and never sent. The proxy can also forward traffic on to your own Burp.

Hosts the target mentions (redirects, links, scripts) are recorded as **discovered**, never allowed. Only you can add one to the scope, with a recorded reason, and the scope file's safety rules still apply.

**Evidence (built, M3.5).** Bound response bodies are stored by SHA-256. A finding is `verified` only at proof level 3+ (data actually extracted) with every evidence quote found verbatim in a bound response; changed evidence drops it back to `candidate`. Findings export as a bundle that `redloom evidence verify` re-checks offline.

**4. Agents (planned).** An orchestrator owns the task queue and a shared asset graph. Recon maps the app, and each hunter takes one bug class on one asset. The verifier starts from a fresh context with only the candidate and its evidence. Status moves `lead → candidate → verified → reported`, or to `rejected`.

**5. Hybrid mode (planned).** Agents run on their own, and you can step in at any time:
- give a command such as "hunt on /api/orders" or "go deeper on this request"
- approve held requests
- hit the kill switch, which stops all agents and traffic immediately

**6. Your choice of LLM (planned).** A thin provider interface with Anthropic and OpenAI-compatible adapters, including local servers. In the Docker setup the engine has no direct internet access. The proxy passes only the target and your LLM provider, and logs provider traffic as metadata only.

Full design: [docs/architecture.md](docs/architecture.md).

## What works today

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run redloom scope validate examples/scope.example.yaml
uv run redloom scope check examples/scope.example.yaml http://localhost:3000/       # ALLOWED
uv run redloom scope check examples/scope.example.yaml http://localhost@evil.test/  # BLOCKED
uv run pytest
```

| Command | What it does |
|---|---|
| `redloom scope validate FILE [--verbose]` | Prints `VALID`, or every reason the file is refused. `--verbose` also shows warnings such as unset identity env vars. |
| `redloom scope check FILE URL [--resolved-ip IP] [--verbose]` | Prints `ALLOWED` or `BLOCKED` with the matching rule or reason. `--resolved-ip` also applies the DNS-rebinding guard. |
| `redloom run --scope FILE` | Validates the scope and refuses to start without a valid one. The engine is not built yet, so a valid scope currently ends with "not implemented". |
| `redloom proxy --scope FILE [--port 8081] [--upstream HOST:PORT] [--provider-host HOST:PORT] [--allow-untagged]` | Runs the scope-enforcing proxy on its own (no agents yet), plus a local control API (status, approve/deny held requests, kill) on 127.0.0.1 with a per-run token. Requests need an `X-Redloom-Agent` header unless `--allow-untagged`. Everything is recorded in `runs/<id>/flows.db`. |
| `redloom kill RUN_ID` / `--run-dir DIR` | Writes the kill file; the proxy refuses all traffic from then on (503). |
| `redloom scope discovered RUN_ID` / `--run-dir DIR` | Lists hosts seen in the run's traffic that are not in the approved scope, and past promotions. |
| `redloom scope promote RUN_ID HOST --reason TEXT [--by NAME]` | Adds a host (`host`, `host:port`, `*.domain`, IP or CIDR) to the run's approved scope, recorded with who, when and why. Refused if it breaks a scope-file safety rule. A running proxy applies it on the next request. |
| `redloom findings list RUN_ID` / `export RUN_ID [--out DIR]` | Lists findings, or writes an evidence bundle (findings, evidence bodies, hashes). Export is refused if a verified finding no longer verifies. |
| `redloom evidence verify BUNDLE` | Re-checks a bundle offline: file hashes, findings, fingerprints, and every quote of every verified finding. |
| `redloom config [--json]` | Shows the effective configuration (defaults < `redloom.toml` < `REDLOOM_*` env vars). |

Once the engine lands, the flow will be:
1. Copy `.env.example` to `.env` and add your LLM key.
2. Copy the example scope to `scope.local.yaml` (git-ignored) and edit it for your target.
3. Run `redloom run --scope scope.local.yaml` against a local [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) container you start yourself.

## Roadmap

| | Milestone | Status |
|---|---|---|
| M1 | Package skeleton, CLI, config, logging | done |
| M2 | Scope loader, strict matcher, kill switch | done |
| M3 | mitmproxy addon, control API, agent proxy tools | done |
| M3.5 | Safety and evidence foundations: secret hygiene, output choke point, discovered vs approved scope, evidence and findings rules | in progress |
| M4 | Burp upstream mode | next |
| M5 | LLM providers | planned |
| M6 | Agents: orchestrator, recon, verifier | planned |
| M7 | Hybrid CLI | planned |
| M8 | Docker sandbox with no direct engine egress | planned |
| M9 | CI | planned |

Details and exit criteria: [docs/roadmap.md](docs/roadmap.md).

## How Redloom differs from Strix

Redloom learns a lot from [Strix](https://github.com/usestrix/strix) (Apache-2.0), an open-source AI pentest agent. Two design choices are deliberately different. Details and sources are in [docs/research/strix.md](docs/research/strix.md).

| | Strix (upstream, read Dec 2026) | Redloom |
|---|---|---|
| **Scope** | Given to the model in the prompt (`strix/agents/prompts/scope.jinja`). We found no code-level block of out-of-scope requests in the repository. | A mandatory scope file, checked in code by a shared matcher. The proxy blocks and logs out-of-scope requests before they are sent, and the agent tools can only reach the target through it (built). |
| **Runtime installs** | The system prompt permits `pip`/`apt`/`npm` installs at runtime (`strix/agents/prompts/system_prompt.jinja`). A third-party report shows a target-planted fake error leading to a malicious install in v1.0.2 ([ez-lbz/strix-vul-report](https://github.com/ez-lbz/strix-vul-report)). | Planned: a pinned tool set with no package installs or generic shell at runtime, target content labelled as untrusted, and a non-root sandbox without sudo. |

## Documentation

- [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Scope file format](docs/scope-file.md)
- Research: [Strix](docs/research/strix.md) · [ARTEX design notes](docs/research/artex-design-notes.md) · [Comparison](docs/research/comparison.md) · [Interceptor choice](docs/research/interceptor.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attributions.
