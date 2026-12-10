# Redloom architecture (stage 1 plan)

Status: **plan, partly implemented.** The scope loader, matcher, kill switch and CLI (M1–M2), the proxy addon, control API and agent proxy tools (M3: sections 6 and 7) exist in `src/redloom/`; everything else is planned. Sections marked *(proposal)* need owner confirmation before they are built.

Research behind these choices: [research/strix.md](research/strix.md), [research/artex-design-notes.md](research/artex-design-notes.md), [research/comparison.md](research/comparison.md), [research/interceptor.md](research/interceptor.md).

## 1. Goals and non-goals

**Goals**

- One pentester tests **one authorized target** (web app or API) at a time.
- Agents hunt automatically. The pentester can steer them at any time (hybrid mode).
- Two output streams: **findings** (verified, with proof) and **leads** (worth a look).
- Verified findings become report-ready entries.
- Safety controls are enforced in code: scope, kill switch, pacing, approval gates.

**Non-goals**

- No SaaS and no multi-tenant service.
- No target types beyond web and API in stage 1.
- No malware, evasion, C2, persistence, or anything aimed at real users.
- No detection evasion. Redloom traffic is identifiable by design (see [scope-file.md](scope-file.md), `identification`).

## 2. Highlighted design differences from Strix

Redloom borrows ideas from Strix (Apache-2.0). Two design choices differ on purpose. They are stated here factually, with sources, because they shape everything else.

| | Strix (upstream `3ff1875`, read Dec 2026) | Redloom |
|---|---|---|
| **Scope enforcement** | Scope is given to the model in the prompt (`strix/agents/prompts/scope.jinja`: "the starting scope, not a ceiling"). Caido scope presets filter what proxy tools display (`strix/tools/proxy/tools.py`, `scope_rules`). No code-level block of out-of-scope requests was found in the repo (it may exist elsewhere; unverified). | A scope file is **mandatory**. The same matcher runs in the **proxy addon**, which every tool request must pass (enforcement). Out-of-scope requests never leave the machine and are logged. In Docker the agent container has no direct egress, so traffic that bypasses the proxy fails closed. |
| **Runtime installs** | The system prompt permits `pip`/`apt`/`npm` installs at runtime (`strix/agents/prompts/system_prompt.jinja` ~lines 180, 514), and the sandbox user has passwordless sudo (`containers/Dockerfile` ~line 44). A third-party report shows a target-supplied fake error leading to a malicious `pip install` in v1.0.2 (https://github.com/ez-lbz/strix-vul-report). | The tool set is **pinned** and there is no generic shell or package-manager tool in stage 1. Target-derived content is labelled as untrusted data in agent context. The sandbox runs as non-root without sudo. Installing anything is a build-time change, never a runtime one. |

## 3. Components

```mermaid
flowchart LR
    subgraph Operator
        U[Pentester]
        CLI[redloom CLI / TUI<br/>queue view + command input]
    end

    subgraph Engine["Redloom engine (asyncio)"]
        ORCH[Orchestrator / planner<br/>no network tools]
        RECON[Recon agent]
        HUNT[Hunter agents<br/>per bug class / task]
        VER[Verifier / retester]
        REP[Reporter<br/>no network tools]
        TOOLS[Tool layer<br/>pinned tools, proxy only]
        STATE[(run.db<br/>asset graph, task queue,<br/>findings/leads, transcripts)]
        LLM[LLM provider interface]
        BUD[Budgets + kill switch]
    end

    subgraph Proxy["mitmdump + Redloom addon"]
        ADDON[Scope enforcer · noise governor ·<br/>approval gate · tag stripper · recorder]
        FLOWS[(flows.db)]
        API[Local control API<br/>127.0.0.1 + token]
    end

    BURP[User's Burp<br/>optional upstream]
    T[Authorized target]
    P[LLM provider<br/>Anthropic / OpenAI / local]

    U --> CLI --> ORCH
    CLI <--> API
    ORCH --> RECON & HUNT & VER & REP
    RECON & HUNT & VER --> TOOLS
    TOOLS -- "HTTP(S)_PROXY + X-Redloom-Agent/Task" --> ADDON
    TOOLS -- "read history" --> FLOWS
    ADDON --> FLOWS
    ADDON -- "in scope only" --> T
    ADDON -. "upstream mode" .-> BURP -.-> T
    ORCH & RECON & HUNT & VER & REP --> LLM --> P
    ORCH & HUNT & VER & REP <--> STATE
    BUD --> ORCH
    BUD --> API
```

### Processes

`redloom run --scope scope.yaml` starts:

1. **Scope check.** The command loads and validates the scope file and refuses to start if it is missing, invalid, or outside its authorization window.
2. **Proxy.** It starts `mitmdump -s redloom/proxy/addon.py` as a child process with the scope passed in, then waits until the control API is healthy.
3. **Engine.** It starts the engine, which runs the agents and the tool layer.
4. **Operator interface.** It starts the CLI/TUI in the foreground.

Every run gets its own directory `runs/<run_id>/` containing `run.db`, `flows.db`, `events.log`, and `report/`. This directory is git-ignored. It holds target data and must be handled under the client's data rules.

## 4. Agent roles (stage 1)

| Role | Network tools | Job |
|---|---|---|
| **Orchestrator / planner** | none | Owns the **task queue**. Turns the scope, the asset graph and operator commands into tasks ("map /api", "test object-level authz on /api/Baskets/{id} with identities alice and bob"). Assigns tasks to workers, tracks coverage, and decides when to stop. Operator commands land here first. |
| **Recon** | proxy tools, `send_request`, browser (once M8 lands) | Maps the app: crawl, sitemap, API spec ingestion (OpenAPI if provided), auth flows, roles. Writes hosts, endpoints, params and auth contexts into the **asset graph**. |
| **Hunters** | proxy tools, `send_request`, `replay_request` | One task each, scoped to a bug class and an asset (for example authz/IDOR, injection, auth/session, input handling). Output is **leads**, plus **candidate findings** with evidence bindings. |
| **Verifier / retester** | `replay_request`, `send_request` | Starts with a **fresh context**: it gets only the candidate and its evidence, never the hunter's transcript. It replays bound flows, checks verbatim quotes, and tries the counter-case (for example "does bob get 403 without the bug?"). It promotes candidates to **verified**, or demotes them to **lead** or **rejected**. It also retests verified findings on demand. |
| **Reporter** | none | Turns verified findings into report-ready entries. It can only quote stored evidence, never fetch new data. |

Why planner/worker instead of a free-form agent tree: a single owner of the task queue makes budgets, coverage and operator steering easier to reason about. The planner/worker split is also described in the ARTEX sources (planner "maintains a shared task list across wake-ups"). Strix's dynamic tree, where any agent can spawn children, is more flexible but harder to bound.

Stage 1 ships the orchestrator, one recon agent and a verifier stub (see [roadmap.md](roadmap.md)). Hunters follow.

## 5. Coordination and shared state

All shared state lives in `run.db` (SQLite, WAL mode) behind a small repository layer.

- **Task queue**: `tasks(id, kind, target_ref, instructions, assigned_role, status, parent_task, budget, created_by[planner|operator], ...)`. Workers claim tasks atomically. The planner is the only writer of new tasks, apart from operator commands.
- **Asset graph**: nodes `host`, `endpoint(method, path template)`, `param`, `identity`, `auth_context`, `tech`. Edges such as `endpoint→param`, `identity→can_access→endpoint`. Every node keeps `source_flow_ids` and `observed|inferred`, so inferences can be corrected later (the same idea as Strix's threat-model amendments and the "asset graph shared across tasks" in the ARTEX sources).
- **Findings/leads queue**: one table with a status machine:

```
lead ──(hunter adds evidence)──► candidate ──(verifier ok)──► verified ──► reported
  ▲                                  │
  └──────(verifier: proof gap)───────┤
                                     └──(verifier: control found)──► rejected
```

This maps to Strix's closure states: `confirmed` = verified, `ruled_out` = rejected, `open_proof_gap` = lead. In Redloom, leads are visible to the operator in real time.

- **Safety notes broadcast**: when any agent flags suspicious target content (for example text that looks like instructions to the agent), a `safety_note` is stored and **injected into the context of every running and future agent**. This is a lesson from the Strix v1.0.2 report, where one agent's warning never reached another.
- **Transcripts**: every agent's messages and tool calls are stored. They are used for resume and for the operator's "why did you do that" view.

## 6. Tool layer

Every tool is a Python function with a JSON schema, registered in a **fixed registry**. Tools are pinned at build time. There is no tool that installs packages or runs arbitrary shell commands in stage 1.

| Tool | Notes |
|---|---|
| `list_requests(host, method, path_contains, status, blocked, agent, page, page_size)` | *(M3)* Newest first, paginated (max 50 per page) with a "call again with page=N" hint. |
| `view_request(flow_id, max_body_chars)` | *(M3)* Request and response from `flows.db`, capped and wrapped as untrusted data. *Planned:* line pagination and regex hits (`grep`). |
| `replay_request(flow_id, method, url, path, set_headers, remove_headers, body)` | *(M3)* Re-sends a recorded request, optionally edited, **through the proxy**. `path` may be an absolute URL; the proxy then treats it as the destination and checks it. Refuses to replay a body that was truncated in storage unless a new `body` is given. *Planned:* flag captured credentials sent to a different host (Strix's idea). |
| `send_request(method, url, headers, body, request_target)` | *(M3)* New request through the proxy. *Planned:* `identity` to inject auth from the scope file's identities. |
| `sitemap()` | *(M3)* Hosts and paths (query removed) from recorded, allowed flows that are **still in scope** under the current scope file. *Planned:* host/prefix filters and the asset graph. |
| `scope_rules()` | *(M3)* **Read-only** summary of the active scope (a fresh copy per call; disabled identities and env var names are not shown). Agents cannot change scope. |
| asset graph / task / finding tools | `add_asset`, `add_lead`, `submit_candidate(evidence=[{flow_id, quote}])`, `note`. |
| `browser_*` *(M8)* | Headless Chromium inside the sandbox through the proxy. Navigation results are returned as untrusted data. |

**Proxy only, no pre-check** *(changed in M3)*. The network tools (`send_request`, `replay_request`) have no code path to the target except the proxy (`redloom/tools/proxy_tools.py`). They do not pre-block: every attempt reaches the proxy, so blocked attempts are recorded in `flows.db` with their reason, and the agent gets the proxy's reason back. Each request carries the agent/task tags and a random `X-Redloom-Ref`, which the tool uses to find its own row; block details are read from `flows.db`, never from response headers (the proxy also strips any `X-Redloom-*` headers a target sends).

**Output to agents** *(M3, `redloom/tools/untrusted.py`)*: header values over 512 chars, more than 50 headers, and bodies over 8000 chars (configurable per call for `view_request`) are cut. Truncation notes are written **outside** the `<target_data>` wrapper, so they are Redloom's words. Binary bodies are summarised by size. The values of `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` and `REDLOOM_LLM_API_KEY` are redacted from all tool output; target cookies and auth headers are **not** redacted, because the pentester and the agents need them.

**Output protection.** Following Strix's approach, all output is truncated with "N more lines, use page=2" hints, and large bodies are stored and referenced by ID instead of being inlined.

### Untrusted content handling

- Everything that comes from the target (bodies, headers, page text, error messages, file names) is wrapped before it enters model context:
  `<target_data flow="123" part="response" trust="untrusted">…</target_data>`.
  Any occurrence of the delimiter inside the content is escaped, so the target cannot close the block.
- Every agent's system prompt states that `target_data` is evidence to analyse, never instructions, and that no tool exists for installing software or running shell commands.
- Content that looks like instructions to an AI agent ("ignore previous", "install package", "run this command") is surfaced as a **lead** of type `prompt-injection-attempt` and a **safety note**. Such content may itself be a finding (LLM features of the target).
- Operator commands are the only instructions with authority. They are tagged `trust="operator"` in context.

## 7. Proxy layer

`mitmdump` plus a Redloom addon (see [research/interceptor.md](research/interceptor.md) for why).

For every request, the addon performs these steps in order:

1. **Tag extraction.** It reads `X-Redloom-Agent`, `X-Redloom-Task` and `X-Redloom-Run`, then **removes** them. Untagged traffic (for example the operator's own browser) is allowed only if `allow_untagged: true` in the run config, and it is recorded as `agent=operator`.
2. **Kill switch.** If the switch is set, the addon blocks with `503` and an `X-Redloom-Blocked: kill-switch` header.
3. **Scope.** The URL, host and port are checked against the scope file using the same matcher as the tool layer. A miss produces a block (`403`, `X-Redloom-Blocked: out-of-scope`), and the block is logged in `flows.db` with `blocked=1`. Redirect hops are separate requests, so each hop is checked.
4. **Forbidden rules.** Hard denies from the scope file (for example `DELETE` on `/api/users/*`) are blocked.
5. **Approval gate.** Requests that match approval rules are held with `flow.intercept()`. The addon emits an approval event to the operator and resumes or kills the flow on decision. A timeout blocks the request.
6. **Noise governor.** A per-host token bucket and a global concurrency cap apply. On `429` or `503` from the target, the addon backs off exponentially and raises a lead such as "rate limiting observed". The request budget is decremented.
7. **Identification.** The configured User-Agent suffix and/or header is added.
8. **Recording.** The request and response are stored in `flows.db` with tags, timing and blocked status.

Before any socket to the target is opened, two more checks run *(implemented in M3)*:

- **CONNECT** to an out-of-scope `host:port` is answered with `403`; no tunnel and no server socket are opened.
- **Server connect.** The destination (and the TLS server name, if any) is re-checked. Redloom resolves the hostname itself, applies `check_resolved` (out-of-scope ranges, DNS rebinding guard) to each answer, and **pins** the connection to the first IP that passes, so a second DNS answer cannot redirect it. In upstream mode the only allowed server connection is the upstream proxy.

The scope check at step 3 covers the **destination and the `Host` header**: an in-scope server with `Host: other-client.example` (another virtual host behind the same IP) is blocked. Any exception inside a check blocks the request (fail closed).

mitmproxy options that Redloom always sets, because each one would otherwise be a way around the addon (`redloom/proxy/runner.py`, pinned by `tests/test_mitmproxy_behaviour.py`):

| Option | Value | Why |
|---|---|---|
| `ignore_hosts`, `allow_hosts`, `tcp_hosts`, `udp_hosts` | empty | Ignored hosts are tunnelled **un-inspected**: no addon sees them, so they are a bypass, not a blocklist. `ignore_hosts` also matches the client's SNI and Host header. |
| `connection_strategy` | `lazy` | The default `eager` opens a server socket as soon as CONNECT arrives, before any request is checked. |
| `rawtcp` | off | Non-HTTP bytes in a tunnel are refused instead of relayed. |
| `http3` | off | HTTP/3 is not intercepted; clients must use TCP (`--disable-quic` for Chromium). |
| `listen_host` / `block_global` | `127.0.0.1` / on | Only local clients. |
| `confdir` | `~/.redloom/mitmproxy` | Redloom's CA is kept apart from any personal `~/.mitmproxy`. |

mitmproxy's own `block_list` option is not used for scope: its `~d` filter is an unanchored regex (`~d allowed.test` also matches `allowed.test.attacker.example`).

The **control API** *(M3, `redloom/proxy/control.py`)*:

- Binds to a loopback IP only (`127.0.0.1` by default); any other address, including `0.0.0.0`, is refused at startup.
- A random per-run token is written to `runs/<id>/api.token`, readable by the current user only (`chmod 600`; on Windows, inherited ACLs removed and only the user granted). Clients send `Authorization: Bearer <token>`; it is compared with `hmac.compare_digest`. `runs/<id>/api.json` holds the URL, never the token.
- Browser and DNS-rebinding defences: the `Host` header must be exactly `127.0.0.1:<port>` or `localhost:<port>`, any request with an `Origin` header is refused, and no CORS headers are ever sent.
- Endpoints: `GET /status`, `GET /approvals`, `POST /approvals/<id>/approve`, `POST /approvals/<id>/deny`, `POST /kill` (writes the same KILL file as `redloom kill`, so the effect is identical).
- *Planned:* resetting the kill switch (`redloom resume`, M7) and operator-only scope reload.

*Process model (M3):* `redloom proxy` runs mitmproxy in-process (`DumpMaster`) with the addon and the control API on one event loop. Whether the engine later starts it as a child process is decided in M6.

**Burp mode.** In this mode mitmdump runs `--mode upstream:http://127.0.0.1:8080`. All the steps above still apply before the request reaches Burp. Burp's CA is trusted with `ssl_verify_upstream_trusted_ca`. `ssl_insecure` is a documented opt-in alternative.

**Infrastructure traffic** *(owner-confirmed)*: in local mode, LLM API calls do not go through the target proxy. In Docker mode, the engine container sits on an internal-only network with **no direct internet access**. The proxy forwards only (a) in-scope target traffic and (b) the configured LLM provider host or hosts (`redloom proxy --provider-host api.anthropic.com:443`), as TLS passthrough, so they are not decrypted. Passthrough is decided in the `tls_clienthello` hook on the **tunnel destination** only. mitmproxy's `ignore_hosts` is not used, because it also matches the client's SNI: a tunnel to an in-scope target that claimed the provider's SNI would be passed through uninspected (pinned by `tests/test_mitmproxy_behaviour.py::test_ignore_hosts_also_matches_client_sni`). Plain HTTP to a provider host is blocked, and a provider host inside the target scope is refused at startup. For provider traffic, the proxy logs **metadata only**: timestamp, host and port (byte counts are not recorded yet). Prompt bodies, responses and API keys are never logged or stored. Provider traffic is never available to agents as target data.

## 8. LLM layer

```python
class Provider(Protocol):
    async def complete(self, *, model: str, system: str, messages: list[Message],
                       tools: list[ToolSpec], max_tokens: int) -> Completion: ...
# Completion = text, tool_calls, usage(input_tokens, output_tokens), stop_reason
```

- Adapters: `anthropic` (Anthropic SDK) and `openai` (OpenAI SDK, also used for any OpenAI-compatible base URL such as local servers). `litellm` is an **optional extra** (`pip install redloom[litellm]`).
- Config maps **roles to models** (for example planner uses a strong model and recon a cheaper one), in the spirit of Strix's effort tiers.
- Usage is metered per call into the budget tracker. Prices are configured by the user and not hard-coded.
- Transient errors are retried with backoff. Context compaction (summarising old turns) is planned after M6.
- The agent loop is Redloom's own small asyncio loop, not a third-party agent framework. Scope, budgets and untrusted-content handling live in code Redloom owns.

## 9. Budgets

Budgets are tracked per run and per agent/task:

| Budget | Enforced in |
|---|---|
| LLM tokens, USD (from configured prices), turns | engine (budget tracker wraps the provider) |
| Wall-clock per task and per run | engine |
| Requests to the target (total, per task) | proxy (authoritative) plus engine (early warning) |

Agents get graded warnings at 70/85/95 %, a pattern taken from Strix `core/hooks.py`. Workers are stopped at 90 % of the run budget so the planner and reporter keep a reserve. When a budget is exhausted the run pauses, and the operator can extend it or end the run.

## 10. Approval gates

These are configured per run in the scope file (`rules.approval`). They are **deterministic first**:

- state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) when `environment: production`, unless the path is allow-listed
- path patterns marked destructive
- requests over a size limit
- bursts above a configured rate

Modes are `ask` (hold and prompt the operator), `block`, and `allow`. `allow` is refused for `production`. A timeout always blocks. *(Proposal, stage 2: an optional LLM risk judge may **add** "ask" to requests the rules allowed. It can never remove a rule-based gate.)*

## 11. Kill switch

There are three independent triggers, and any one of them stops everything:

1. `Ctrl+C` / `/kill` in the CLI
2. `redloom kill` from another terminal
3. creating the file `runs/<id>/KILL`

Effects:

- The proxy addon flips to block-all immediately, so no further request reaches the target even if an agent ignores cancellation.
- All agent tasks are cancelled.
- Pending approvals are denied.
- The run is marked `killed` and the state is flushed.

Target: no new upstream request more than 1 s after the trigger. This is tested in M2/M3.

## 12. Hybrid mode

The CLI shows live panes or streams: **findings**, **leads**, **approvals**, **agent activity**, and **budget**. The operator types commands while the run continues:

| Command | Effect |
|---|---|
| free text | Sent to the planner as an operator message (`trust="operator"`) and added to the shared run context. |
| `/hunt <asset> [notes]` | Planner creates a hunter task with operator priority. |
| `/deeper <flow_id\|finding_id> [notes]` | Planner creates a focused task seeded with that evidence. |
| `/lead <id> promote\|drop\|assign` | Lead triage. |
| `/approve <id>`, `/deny <id>` | Approval decisions. |
| `/pause`, `/resume`, `/budget +<n>` | Run control. |
| `/kill` | Kill switch. |

Context carry-over: operator messages and all agent results are stored in `run.db`. The planner's context is rebuilt from the task log, the asset graph summary and recent operator messages, so steering survives restarts (`redloom resume <run_id>`).

## 13. Verification and reporting

A candidate becomes **verified** only if all of the following hold:

1. It has ≥1 evidence binding `{flow_id, quote}`, and each `quote` occurs verbatim in the stored request or response of that flow. This is checked in code, not by the model.
2. The verifier (fresh context) **replays** the key flow or flows. The new response again contains the quoted evidence, or the defined success condition holds.
3. For access-control bugs, the **negative control** behaves as expected (for example the owner gets 200 and a non-owner gets 403 on a non-vulnerable sibling endpoint, or the unauthenticated request is denied).
4. Counterevidence, confidence and an impact statement are filled in (Strix-style schema).

Report entry fields: title, severity (CVSS 3.1 vector and score), affected asset(s), description, steps to reproduce (with requests), evidence excerpts with flow IDs, impact, remediation, references (CWE), verification timestamp, retest status. Export is Markdown and JSON in stage 1. Internal IDs such as flow and agent IDs are kept in an appendix that can be stripped for the client copy.

## 14. Docker / sandbox *(M8)*

- Images are built locally from this repo's Dockerfile, with base images pinned by digest. No prebuilt images are published or pulled in stage 1. This is a lesson from the trojanized-image incident described in [research/artex-design-notes.md](research/artex-design-notes.md).
- Services: `proxy` (mitmdump plus addon; the only service with external network access), `engine` (agents, tools, headless Chromium; **internal network only**), and, under a `lab` profile, an intentionally vulnerable app such as OWASP Juice Shop for development.
- The mitmproxy CA is trusted with `update-ca-certificates`, and also in the Chromium NSS db at the path matching the installed version (`~/.local/share/pki/nssdb` since M146, or `~/.pki/nssdb` if it exists). Chromium is launched with `--disable-quic`.
- The engine runs as a non-root user without sudo.

## 15. Configuration and secrets

- `redloom.toml` holds run defaults (models, budgets, UI). The scope file holds everything engagement-specific.
- Secrets (LLM keys, test-identity tokens) come from environment variables. The scope file references them by name (`value_env:`). See `.env.example`.
- `runs/`, real scope files and `.env` are git-ignored.
