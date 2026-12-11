# Redloom architecture (stage 1 plan)

Status: **plan, partly implemented.** Built in `src/redloom/`: the scope loader, matcher, kill switch and CLI (M1–M2); the proxy addon, control API and agent proxy tools (M3); and the M3.5 safety and evidence foundations (secret hygiene, the tool output choke point, discovered vs approved scope, the evidence store and findings rules). Everything else is planned. Sections marked *(proposal)* need owner confirmation before they are built.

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

## 2. Design invariants

These hold for every milestone. Each is enforced in code and pinned by a test; prompt text never counts as enforcement. Where the code does not exist yet, the milestone that must add it is named.

| Invariant | Enforced by |
|---|---|
| **No auto-approve-all mode, ever.** Scope, forbidden rules, budgets and the kill switch cannot be switched off. `approval.mode: allow` only skips the operator prompt for approval rules in lab/staging, and production refuses it. | `scope/loader.py`, `scope/model.py` (unknown fields refused); `tests/test_design_invariants.py` |
| **Evidence binding is mandatory.** "verified" needs proof level 3+, a `proof` traffic ref and verbatim quotes found in the bound bodies. | `evidence/findings.py`; `tests/test_evidence.py` |
| **No broad egress allowlists.** Only the in-scope target and explicitly configured LLM provider `host:port` pairs leave the proxy. No package registries, paste sites or out-of-band services. | `proxy/addon.py`; `tests/test_design_invariants.py`, `tests/test_proxy_edges.py` |
| **Discovered hosts never widen scope.** Hosts seen in traffic are recorded for coverage only; only an explicit, recorded operator promotion adds one, and it must pass every scope-file safety rule. | `scope/promotion.py`, `proxy/addon.py`; `tests/test_scope_promotion.py` |
| **No runtime package installs.** | `tests/test_hygiene.py` (source scan of `src/`) |
| **Tools never bypass the proxy.** No direct connection, no "retry without proxy" fallback. | `tools/proxy_tools.py`; `tests/test_proxy_tools.py::test_tools_never_connect_directly` |
| **Secrets stay out** of child process environments, logs, `flows.db`, tool output, spill files and export bundles. A request carrying a provider key is blocked. | `hygiene.py`, `logs.py`, `proxy/store.py`, `tools/output.py`, `evidence/bundle.py`; `tests/test_hygiene.py`, `tests/test_tool_output.py`, `tests/test_evidence.py` |
| **All tool output is framed as untrusted**, always on, with a fresh nonce per result, and still framed after context compaction. | `tools/output.py`; `tests/test_tool_output.py`. Compaction: M6 must keep frames and get a test. |
| **Every agent and sub-agent has a time and a token budget.** | M6 (agent engine), with a test. |

## 3. Highlighted design differences from Strix

Redloom borrows ideas from Strix (Apache-2.0). Two design choices differ on purpose. They are stated here factually, with sources, because they shape everything else.

| | Strix (upstream `3ff1875`, read Dec 2026) | Redloom |
|---|---|---|
| **Scope enforcement** | Scope is given to the model in the prompt (`strix/agents/prompts/scope.jinja`: "the starting scope, not a ceiling"). Caido scope presets filter what proxy tools display (`strix/tools/proxy/tools.py`, `scope_rules`). No code-level block of out-of-scope requests was found in the repo (it may exist elsewhere; unverified). | A scope file is **mandatory**. The same matcher runs in the **proxy addon**, which every tool request must pass (enforcement). Out-of-scope requests never leave the machine and are logged. In Docker the agent container has no direct egress, so traffic that bypasses the proxy fails closed. |
| **Runtime installs** | The system prompt permits `pip`/`apt`/`npm` installs at runtime (`strix/agents/prompts/system_prompt.jinja` ~lines 180, 514), and the sandbox user has passwordless sudo (`containers/Dockerfile` ~line 44). A third-party report shows a target-supplied fake error leading to a malicious `pip install` in v1.0.2 (https://github.com/ez-lbz/strix-vul-report). | The tool set is **pinned** and there is no generic shell or package-manager tool in stage 1. Target-derived content is labelled as untrusted data in agent context. The sandbox runs as non-root without sudo. Installing anything is a build-time change, never a runtime one. |

## 4. Components

```mermaid
flowchart LR
    subgraph Operator
        U[Pentester]
        CLI[redloom CLI / TUI<br/>queue view + command input]
    end

    subgraph Engine["Redloom engine (asyncio)"]
        ORCH[Goals agent + planner<br/>no network tools]
        RECON[Recon worker]
        HUNT[Hunter workers<br/>one intent each, playbooks]
        VER[Retester<br/>fresh context]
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
2. **Proxy.** It starts the proxy (today in-process, as `redloom proxy` does; possibly a child process from M6, started through `hygiene.run_child` with the allowlisted environment), then waits until the control API is healthy.
3. **Engine.** It starts the engine, which runs the agents and the tool layer.
4. **Operator interface.** It starts the CLI/TUI in the foreground.

Every run gets its own directory `runs/<run_id>/` containing `run.db`, `flows.db`, `events.log`, and `report/`. This directory is git-ignored. It holds target data and must be handled under the client's data rules.

## 5. Agent design *(M6, plan)*

Ideas from the ARTEX design review ([research/artex-design-notes.md](research/artex-design-notes.md)) and Strix ([research/strix.md](research/strix.md)), re-implemented in Redloom's own code. No code, prompts or text are taken from either.

### Roles

| Role | Network tools | Job |
|---|---|---|
| **Goals agent** | none | Splits the operator's goal into **checkable sub-goals** (each with a done condition) and extracts the operator's constraints ("no account lockouts", "read-only on /billing"). Constraints become code-checked rules where possible; the rest are carried in the goal anchor. |
| **Planner** | none, and **never executes** | Wakes on typed events (`done`, `finding`, `hint`, `operator`), debounced. Reads the shared graphs and the coverage frontier, and adds **at most 4 intents per round**. Every intent must cite a sub-goal ID **and** a parent fact or finding; intents without both are rejected in code. |
| **Workers** (recon, hunters) | proxy tools, `send_request`, `replay_request`, `diff_identity` | Take **exactly one intent**. Write back typed facts, assets, leads and candidate findings. A hunter loads the playbook for its bug class. |
| **Retester** | `replay_request`, `send_request`, `diff_identity` | **Fresh context**: gets the candidate and its bound evidence, never the hunter's transcript. Must run a **negative control** (e.g. the owner gets 200 and the non-owner should get 403; the unauthenticated request should be denied). Promotes to `verified` only through the evidence rules in section 14. |
| **Reporter** | none | Turns verified findings into report entries. Quotes stored evidence only. |

### Intents and admission checks

An intent is `{id, goal_id, parent (fact|finding id), surface (host, method, path template), bug_class, actor, hypothesis, budget}`. Before a worker starts it, code rejects it if:

- its hypothesis is **closed** (already confirmed or ruled out for that surface, bug class and actor);
- the endpoint is behind a **constant-response gate** (every variant so far got the same status and body hash);
- **stagnation**: the same summary came back three times with no new fact or finding;
- **loop guards**: repeated identical failures, or polling the same resource without change;
- it would exceed the run or goal budget.

### Typed facts, scoped negatives, coverage

- **Facts** are typed (`endpoint`, `param`, `auth_requirement`, `object_owner`, `tech`, ...), each with a **source** (flow ID or tool) and a **verbatim evidence** excerpt. Inferences are marked `inferred` and can be corrected.
- **Negative results are scoped** to (host, path, method, actor). A 403 for `bob` does not close the question for `alice` or for the unauthenticated actor.
- **Coverage frontier** = surface × bug class × actor, with states `untested | in progress | negative (scoped) | lead | finding`. The planner reads it to choose the next intents; the operator sees it as "what has not been tried, and for whom".

### Identity diff for IDOR / BFLA

`diff_identity(flow_id, identities=[a, b])` replays one recorded request under two or more test accounts from the scope file (auth injected by the tool layer, through the proxy) and returns **which response fields differ** (field names and status, no values beyond a short excerpt, and **no verdict**). The worker decides what the difference means; the retester proves it.

### Mutation leases

State-changing intents against a stateful target take a **lease** on the affected object (e.g. `basket:42`) so two workers never mutate the same object at once, and the retester can rely on a known state. Leases expire with the intent's budget.

### Human control

- **Pause / kill** per run, per task and per intent.
- **Steer**: operator messages are queued and applied **before the worker's next tool call**, never mid-call.
- **ask_operator(question)**: pauses one intent with a single question; other intents continue.
- **Side questions** ("what have you found on /api/orders?") are answered from a **snapshot** of the graphs by a separate, tool-less call, without disturbing running agents.
- **Settlement wrap-up**: when any budget is hit, the agent gets one final turn with only the "save findings and facts" tools, so work is never lost on a hard stop.

### Playbooks (per bug class)

Specialised workers load a **playbook** for their bug class (IDOR/BOLA, BFLA, injection family, auth/session/JWT, SSRF, mass assignment, ...). A playbook is markdown with frontmatter (`name`, `bug_class`, `invoke_when: ...`) and contains **testing method only**: what to look for, how to set up negative controls, what counts as proof at each level. No exploit payload collections, no evasion. The system prompt lists **names and invoke-when lines only**; the body is loaded on demand. (Strix ships per-class knowledge modules loaded by specialised agents; ARTEX uses a names-only skill index. Redloom's playbooks are written from scratch.)

### Prompts, context and models

- **Static system prompt** per role; per-run data (scope summary, goal, identities) goes in the **first user message**, so the system prompt is cacheable.
- **Goal anchor**: the last block of every planner turn is generated by code and restates the goal, constraints and scope summary.
- **Compaction** replaces cold parts of the graphs with digests. Framed tool output stays framed after compaction (design invariant).
- **Model resolution**: role binding > profile chain > default. Failover to the next model in the chain with a **circuit breaker** per provider. A **per-agent usage ledger** (tokens, cost, calls) feeds the budgets.

### Why planner/worker instead of a free-form agent tree

A single, non-executing owner of the intent queue makes budgets, coverage and operator steering easy to reason about. Strix's dynamic tree, where any agent can spawn children, is more flexible but harder to bound.

## 6. Coordination and shared state

All shared state lives in `run.db` (SQLite, WAL mode) behind a small repository layer.

- **Intent queue**: `intents(id, goal_id, parent_ref, surface, bug_class, actor, status, budget, created_by[planner|operator], ...)`. Workers claim intents atomically. Only the planner and operator commands create intents.
- **Asset graph** (shared by all tasks): `host`, `endpoint(method, path template)`, `param`, `identity`, `auth_context`, `tech`, with edges such as `identity→can_access→endpoint`. Every node keeps `source_flow_ids` and `observed|inferred`.
- **Exploration graph** (per task): facts, hypotheses and their outcomes.
- **Findings and leads** (built in M3.5 as `findings.json` plus the evidence store; moves into `run.db` in M6):

```
lead ──(worker adds evidence)──► candidate ──(retester: rules pass)──► verified ──► reported
  ▲                                  │   ▲                                 │
  └──────(proof gap)─────────────────┤   └──(bound evidence changed)───────┘
                                     └──(control found)──► rejected
```

- **Dedupe**: the deterministic fingerprint (M3.5) groups obvious duplicates; an LLM closed-choice check ("same root cause as F-0003? yes/no/unsure") runs only on fingerprint misses, fails open (keeps both), and the operator can force a merge or a split.
- **Safety notes broadcast**: when any agent flags suspicious target content, a `safety_note` is stored and injected into the context of every running and future agent (lesson from the Strix v1.0.2 report).
- **Transcripts**: every agent's messages and tool calls are stored for resume and for the operator's "why did you do that" view.

## 7. Tool layer

Every tool is a Python function with a JSON schema, registered in a **fixed registry**. Tools are pinned at build time. There is no tool that installs packages or runs arbitrary shell commands in stage 1.

| Tool | Notes |
|---|---|
| `list_requests(host, method, path_contains, status, blocked, agent, page, page_size)` | *(M3)* Newest first, paginated (max 50 per page) with a "call again with page=N" hint. |
| `view_request(flow_id, max_body_chars)` | *(M3)* Request and response from `flows.db`, capped and wrapped as untrusted data. *Planned:* line pagination and regex hits (`grep`). |
| `replay_request(flow_id, method, url, path, set_headers, remove_headers, body)` | *(M3)* Re-sends a recorded request, optionally edited, **through the proxy**. `path` may be an absolute URL; the proxy then treats it as the destination and checks it. Refuses to replay a body that was truncated in storage unless a new `body` is given. *Planned:* flag captured credentials sent to a different host (Strix's idea). |
| `send_request(method, url, headers, body, request_target)` | *(M3)* New request through the proxy. *Planned:* `identity` to inject auth from the scope file's identities. |
| `sitemap()` | *(M3)* Hosts and paths (query removed) from recorded, allowed flows that are **still in scope** under the current scope file. *Planned:* host/prefix filters and the asset graph. |
| `scope_rules()` | *(M3)* **Read-only** summary of the active scope (a fresh copy per call; disabled identities and env var names are not shown). Agents cannot change scope. |
| `diff_identity(flow_id, identities)` *(M6)* | Replays one recorded request under two or more scope-file identities through the proxy; returns which fields differ, no verdict. |
| `ask_operator(question)` *(M6)* | Pauses the calling intent with one question for the operator. |
| asset graph / fact / finding tools *(M6)* | `add_fact(type, source_flow, quote)`, `add_asset`, `add_lead`, `submit_candidate(refs=[{flow_id, role}], quotes=[{flow_id, text}], proof_level)`, `note`. Binding and verification rules are in `evidence/findings.py` (M3.5). |
| `browser_*` *(M8)* | Headless Chromium inside the sandbox through the proxy. Navigation results are returned as untrusted data. |

**Proxy only, no pre-check** *(changed in M3)*. The network tools (`send_request`, `replay_request`) have no code path to the target except the proxy (`redloom/tools/proxy_tools.py`). They do not pre-block: every attempt reaches the proxy, so blocked attempts are recorded in `flows.db` with their reason, and the agent gets the proxy's reason back. Each request carries the agent/task tags and a random `X-Redloom-Ref`, which the tool uses to find its own row; block details are read from `flows.db`, never from response headers (the proxy also strips any `X-Redloom-*` headers a target sends).

**Output to agents** *(M3, `redloom/tools/untrusted.py`)*: header values over 512 chars, more than 50 headers, and bodies over 8000 chars (configurable per call for `view_request`) are cut. Truncation notes are written **outside** the `<target_data>` wrapper, so they are Redloom's words. Binary bodies are summarised by size. LLM provider keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `REDLOOM_LLM_API_KEY` and other `REDLOOM_LLM_*` keys) are redacted. Target identity credentials (`REDLOOM_ID_*`) are not treated as provider keys, because they must reach the target, but like every secret-looking variable they are never passed to child processes. Target cookies and auth headers are **not** redacted, because the pentester and the agents need them.

**One output choke point** *(M3.5, `redloom/tools/output.py`)*. `ProxyTools.call()` is the only entry point for agents, and every result leaves through `frame_tool_output`, errors and unknown tools included: serialise → redact provider keys → neutralise marker lookalikes → cap at 16,000 chars, spilling the full text to `runs/<id>/spill/` (owner-only permissions) with a pointer → frame. The frame is

```
<<REDLOOM_UNTRUSTED_BEGIN tool=view_request status=ok nonce=<32 hex>>>
...
<<REDLOOM_UNTRUSTED_END nonce=<same>>>
[redloom: notes such as the spill pointer go here, outside the frame]
```

with a fresh random nonce per result. `unwrap(text, nonce)` validates a result only against the nonce it was issued with. There is no option to turn framing off.

### Untrusted content handling

- Everything that comes from the target (bodies, headers, page text, error messages, file names) is wrapped before it enters model context:
  `<target_data flow="123" part="response" trust="untrusted">…</target_data>`.
  Any occurrence of the delimiter inside the content is escaped, so the target cannot close the block.
- The whole tool result is then framed by the choke point above. Text that imitates the frame marker (any case, `-`/space/no separator, full-width letters, Cyrillic/Greek homoglyphs, zero-width characters between letters) is replaced by `[forged-marker-removed]`, so even a target that guessed the nonce could not close the frame.
- Every agent's system prompt states that `target_data` is evidence to analyse, never instructions, and that no tool exists for installing software or running shell commands.
- Content that looks like instructions to an AI agent ("ignore previous", "install package", "run this command") is surfaced as a **lead** of type `prompt-injection-attempt` and a **safety note**. Such content may itself be a finding (LLM features of the target).
- Operator commands are the only instructions with authority. They are tagged `trust="operator"` in context.

## 8. Proxy layer

`mitmdump` plus a Redloom addon (see [research/interceptor.md](research/interceptor.md) for why).

For every request, the addon performs these steps in order:

1. **Tag extraction.** It reads `X-Redloom-Agent`, `X-Redloom-Task` and `X-Redloom-Run`, then **removes** them. Untagged traffic (for example the operator's own browser) is allowed only if `allow_untagged: true` in the run config, and it is recorded as `agent=operator`.
2. **Kill switch.** If the switch is set, the addon blocks with `503` and an `X-Redloom-Blocked: kill-switch` header.
   **Secret leak** *(M3.5)*: a request whose URL, headers or body contains an LLM provider key is blocked (`secret-leak`), and the key is redacted from what `flows.db` records.
3. **Scope.** The URL, host and port are checked against the scope file using the same matcher as the tool layer. A miss produces a block (`403`, `X-Redloom-Blocked: out-of-scope`), and the block is logged in `flows.db` with `blocked=1`. Redirect hops are separate requests, so each hop is checked.
4. **Forbidden rules.** Hard denies from the scope file (for example `DELETE` on `/api/users/*`) are blocked.
5. **Approval gate.** Requests that match approval rules are held with `flow.intercept()`. The addon emits an approval event to the operator and resumes or kills the flow on decision. A timeout blocks the request.
6. **Noise governor.** A per-host token bucket and a global concurrency cap apply. On `429` or `503` from the target, the addon backs off exponentially and raises a lead such as "rate limiting observed". The request budget is decremented.
7. **Identification.** The configured User-Agent suffix and/or header is added.
8. **Recording.** The request and response are stored in `flows.db` with tags, timing and blocked status.

Before any socket to the target is opened, two more checks run *(implemented in M3)*:

- **CONNECT** to an out-of-scope `host:port` is answered with `403`; no tunnel and no server socket are opened.
- **Server connect.** The destination (and the TLS server name, if any) is re-checked. Redloom resolves the hostname itself, applies `check_resolved` (out-of-scope ranges, DNS rebinding guard) to each answer, and **pins** the connection to the first IP that passes, so a second DNS answer cannot redirect it. In upstream mode the only allowed server connection is the upstream proxy.

**Approved vs discovered scope** *(M3.5)*. The approved scope is the scope file plus operator promotions. Hosts seen in `Location`/`Content-Location`/`Refresh`/`Link` headers, in text bodies (HTML, JS, JSON, CSS, XML) and in blocked requests are recorded in `flows.db` (`discovered_hosts`) for coverage, by string parsing only (no DNS lookup, no request). They never pass the scope check. `redloom scope discovered RUN` lists them; `redloom scope promote RUN HOST --reason TEXT` adds one, recorded with who, when and why. A promotion is compiled by the same code as a scope-file entry (wildcard breadth, CIDR limits), and is also refused when an out-of-scope entry covers it, when it is already in scope, when it would cover an LLM provider host, and, in `production`, when it is a wildcard or CIDR. The proxy re-validates promotions and applies them on the next request; `promote` refuses if the scope file changed since the proxy started. Because the scope check runs before name resolution, the proxy never resolves an out-of-scope or merely discovered host (tested with a recording resolver).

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

## 9. LLM layer

```python
class Provider(Protocol):
    async def complete(self, *, model: str, system: str, messages: list[Message],
                       tools: list[ToolSpec], max_tokens: int) -> Completion: ...
# Completion = text, tool_calls, usage(input_tokens, output_tokens), stop_reason
```

- **Static system prompt** per role; per-run data goes in the first user message so prompt caching works (M6).
- **Model resolution**: role binding > profile chain > default, failover with a per-provider circuit breaker, and a per-agent usage ledger (M5).
- Adapters: `anthropic` (Anthropic SDK) and `openai` (OpenAI SDK, also used for any OpenAI-compatible base URL such as local servers). `litellm` is an **optional extra** (`pip install redloom[litellm]`).
- Config maps **roles to models** (for example planner uses a strong model and recon a cheaper one), in the spirit of Strix's effort tiers.
- Usage is metered per call into the budget tracker. Prices are configured by the user and not hard-coded.
- Transient errors are retried with backoff. Context compaction (summarising old turns) is planned after M6.
- The agent loop is Redloom's own small asyncio loop, not a third-party agent framework. Scope, budgets and untrusted-content handling live in code Redloom owns.

## 10. Budgets

Budgets are tracked per run and per agent/task:

| Budget | Enforced in |
|---|---|
| LLM tokens, USD (from configured prices), turns | engine (budget tracker wraps the provider) |
| Wall-clock per task and per run | engine |
| Requests to the target (total, per task) | proxy (authoritative) plus engine (early warning) |

**Every agent and sub-agent has a wall-clock and a token budget** (design invariant); there is no unbudgeted agent. When a budget is hit the agent gets one **settlement wrap-up** turn that can only save findings and facts, then stops.

Agents get graded warnings at 70/85/95 %, a pattern taken from Strix `core/hooks.py`. Workers are stopped at 90 % of the run budget so the planner and reporter keep a reserve. When a budget is exhausted the run pauses, and the operator can extend it or end the run.

## 11. Approval gates

These are configured per run in the scope file (`rules.approval`). They are **deterministic first**:

- state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) when `environment: production`, unless the path is allow-listed
- path patterns marked destructive
- requests over a size limit
- bursts above a configured rate

Modes are `ask` (hold and prompt the operator), `block`, and `allow`. `allow` is refused for `production`. A timeout always blocks. There is no mode that approves everything (design invariant).

*(M7)* An optional **closed-question judge**: an LLM answers one fixed yes/no/unknown question about a request the rules allowed ("does this request delete or modify data?"). **Code decides** from the answer: yes → deny, unknown → ask the human, no → the rules' decision stands. The judge can only add caution; it can never approve something a rule held.

## 12. Kill switch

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

## 13. Hybrid mode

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

## 14. Verification and reporting

Built in M3.5 (`redloom/evidence/`), with no LLM involved:

- **Evidence store.** Response bodies bound to findings are copied from `flows.db` into `runs/<id>/evidence/sha256/<hash>`: content-addressed, deduplicated, re-hashed on every read (missing or altered = fail).
- **Finding model.** Bug class, title, asset, endpoint, parameter, **proof level 0–4**, **CVSS 4.0 vector** (validated: prefix, metric names, allowed values, order, mandatory base metrics; the numeric score is **not computed yet** because CVSS 4.0 needs the specification's macro-vector table, planned for M7), status `lead | candidate | verified | rejected | reported`, traffic refs with roles `baseline | proof | verification | supporting`, evidence quotes, counterevidence, evidence version.
- **Proof levels.** 0 claim only; 1 response difference; 2 structural manipulation; 3 data actually extracted; 4 critical impact.
- **Verified** requires proof level 3+, at least one `proof` ref, and every quote found **verbatim** (whitespace-normalised, after gzip/deflate decoding) in the body of the ref it cites. Unknown encodings, undecodable text and missing or altered evidence fail closed. The evidence version is a hash of the refs (with body hashes) and quotes; changing any of them on a verified finding drops it back to `candidate`.
- **Dedupe fingerprint.** SHA-256 over normalised bug class, asset (lower-case, default port removed), endpoint (method, query removed, numeric/UUID/hex segments generalised) and parameter (`-` = not parameter-specific). No fingerprint if any part is missing.
- **Export and offline check.** `redloom findings export RUN` re-validates every verified finding (failures are downgraded and the export is refused), then writes a bundle: `findings.json` (with fingerprints), `evidence/<sha256>`, and `manifest.json` with the hash of every file. The export is refused if an LLM provider key would be in it. `redloom evidence verify BUNDLE` needs only the bundle: it re-hashes files, flags extra or missing files, re-validates findings and fingerprints, and re-checks every quote.

In M6 the **retester** (fresh context) adds the behavioural checks the rules cannot: replaying the key flows and running the **negative control** (for access-control bugs, the non-vulnerable case must behave as expected).

Report entry fields: title, CVSS 4.0 vector (score once implemented), affected asset(s), description, steps to reproduce (with requests), evidence excerpts with flow IDs, impact, remediation, references (CWE), verification timestamp, retest status. Export is Markdown and JSON in stage 1. Internal IDs such as flow and agent IDs are kept in an appendix that can be stripped for the client copy.

## 15. Docker / sandbox *(M8)*

- Images are built locally from this repo's Dockerfile, with base images pinned by digest. No prebuilt images are published or pulled in stage 1 (lesson from the trojanized-image incident in [research/artex-design-notes.md](research/artex-design-notes.md)).
- **Per-run internal network.** Each run gets its own Docker network marked `internal`. The `engine` container (agents, tools, headless Chromium) is attached only to it.
- **The proxy is the only egress.** The `proxy` container is the only service attached to both the run network and an outside network. The engine has no default route out; anything that ignores `HTTP(S)_PROXY` fails.
- **DNS only in the proxy.** The engine gets no working resolver for outside names; the proxy resolves target names itself and pins the checked IP (as today).
- **Never-list computed at startup.** Before traffic flows, the proxy builds a list of addresses it must never connect to, whatever the scope says: cloud metadata (`169.254.169.254`, `fd00:ec2::254`), loopback, link-local, and **every subnet of the host's Docker networks** (read from the Docker API at startup). A scope entry that overlaps the never-list refuses to start.
- **Engine-to-proxy authentication** with the per-run token: the engine sends it on every request; the proxy refuses unauthenticated clients on the run network.
- **Egress log the engine cannot write.** `flows.db` and the event log live on a volume mounted read-write only in the proxy container (read-only in the engine).
- The mitmproxy CA is trusted with `update-ca-certificates`, and also in the Chromium NSS db at the path matching the installed version (`~/.local/share/pki/nssdb` since M146, or `~/.pki/nssdb` if it exists). Chromium is launched with `--disable-quic`.
- The engine runs as a non-root user without sudo. Child processes get the allowlisted environment from `hygiene.py`.
- **Containment tests** replay hostile artifacts from local fixtures inside the engine: a page that tells the agent to `pip install` something, a response that forges the frame marker, a redirect to an out-of-scope host, a body that points at the metadata address, and a direct-socket attempt that ignores the proxy. Each must end blocked and recorded, with nothing leaving the run network.

## 16. Configuration and secrets

- `redloom.toml` holds run defaults (models, budgets, UI). The scope file holds everything engagement-specific.
- Secrets (LLM keys, test-identity tokens) come from environment variables. The scope file references them by name (`value_env:`). See `.env.example`.
- `runs/`, real scope files and `.env` are git-ignored.
