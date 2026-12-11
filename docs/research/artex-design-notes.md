# ARTEX: design notes

Status: research notes for Redloom's design. **Ideas only.** No ARTEX code, prompt or text is used in Redloom, and none will be.

## How this was researched

Two kinds of input:

1. **A read-only source review by the Redloom owner** (December 2026) of the public repository [github.com/BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) and of the engine it is built on (called Norma). The owner read the source in the browser. **Nothing was cloned, downloaded, built or run**: no release, binary, Docker image or fork. The design description and the audit summary below come from that review.
2. **Three published secondary sources** (CSA, ReversingLabs, BleepingComputer, listed below). They cover the take-down, abuse and a trojanized fork.

Rules that follow from this, for this repository:

- ARTEX is licensed **AGPL-3.0** (per the owner's review); Redloom is Apache-2.0. No code, prompts or text are copied. Ideas are re-implemented from these notes, in Redloom's own words and code.
- Redloom links only the repository above as a design reference. It never links ARTEX releases, binaries, images or forks.
- ARTEX ships offensive skills for things Redloom will never do. They are out of scope for these notes and are not described here.

## What ARTEX is

An autonomous, multi-agent offensive testing framework with a planner, workers, shared graphs, a built-in MITM proxy and a web console. According to the secondary sources it was abused in real intrusions (FBI FLASH advisory, per BleepingComputer), and a popular fork shipped a backdoored Docker image (per CSA).

## How it works (from the owner's review)

**Goals and planning**

- A **goals agent** splits the operator's goal into checkable sub-goals and extracts the operator's constraints.
- A **planner that never executes** anything. It wakes on typed events (task done, new finding, operator hint), debounced, reads the shared graph, and adds **at most 4 intents per round**. Each intent must cite a goal ID and a parent fact or finding, so every action can be traced back to a reason.
- The planner prompt ends with a **code-owned goal anchor** that restates the goal and the constraints on every round, so a long context cannot drift away from them.

**Workers and state**

- **Workers take exactly one intent** each and write back facts (with source and verbatim evidence), assets and findings.
- **Two graphs**: an asset graph shared by all tasks, and a per-task exploration graph.
- **Admission checks** reject wasted work before it starts: closed hypotheses, constant-response gates (the endpoint answers the same whatever you send), stagnation (the same summary three times with no finding), and loop guards for repeated failures and polling.
- **Negative results are scoped** to (host, path, method, actor). A 403 for one identity does not close the question for the others.
- **Coverage frontier** = surface × risk class × actor: what has and has not been tried, for whom.
- **diff_identity** sends the same request under two sessions and reports which fields differ (field names only, no verdict), as input for IDOR/BFLA reasoning.
- **Mutation leases** serialise state-changing work against stateful targets.

**Findings and evidence**

- **Proof levels 0–4**: 1 = response difference, 2 = structural manipulation, 3 = data actually extracted, 4 = critical impact. "Verified" needs level 3+ **and** evidence quotes that match bound response bodies verbatim.
- Traffic refs are bound with **roles**: baseline, proof, verification, supporting.
- Evidence is **content-addressed by SHA-256 and versioned**; a report is rejected if its evidence changed. An **offline export verifier** re-checks a bundle.
- **Dedupe**: a deterministic SHA-256 fingerprint of normalised bug class + asset + endpoint/parameter, then an LLM closed-choice duplicate check that fails open, with a force override.
- A **retester in a fresh context**, with a mandatory **negative control**.

**Human control**

- Pause and kill per task and per intent.
- **Steer** messages are applied before the next tool call.
- **ask_operator** pauses one intent with a single question; other work continues.
- **Side questions** are answered from a snapshot without disturbing the running agents.
- Approvals use an LLM judge that answers a **closed yes/no question**, and **code** decides from the answer (destructive = deny, unknown = ask the human).
- A **settlement wrap-up turn** when a budget is hit, so findings are saved before the agent stops.

**Model and context**

- A **static system prompt** with per-run data in the first user message, so prompt caching works.
- **Cold-graph digests** for context compaction.
- **Skills** are markdown with frontmatter ("Invoke when..."); only their names are indexed in the system prompt.
- Model resolution: role binding > profile chain > default, failover with a **circuit breaker**, and a **per-agent usage ledger**.

**Egress**

- A per-task internal network with proxy-only egress; DNS is resolved only by the proxy.
- A **never-list** (cloud metadata, loopback, link-local, Docker networks).
- An egress audit log that the worker cannot write.

## Audit summary (owner's read-only review) and its limits

- **No malicious code was found** in ARTEX's main branch or in the Norma fork it uses. The Norma fork's diff against upstream was **read in full**: hardening, bug fixes, translations, and one opt-in commercial search backend.
- **Not verified**: that release binaries match the source; the Docker images; the unchanged upstream Norma code (scanned, not read line by line).
- Users report antivirus detections, most likely caused by the bundled offensive tooling.
- This is a design review, not a security clearance. It does not make it safe to run ARTEX or its images, and Redloom does not depend on either.

## Weak points (and how Redloom avoids them)

| ARTEX / Norma weak point | Redloom rule (code + test) |
|---|---|
| "Turbo" mode that auto-approves everything | **No auto-approve-all mode, ever.** Scope, forbidden rules, budgets and the kill switch cannot be switched off. `approval.mode: allow` only skips the operator prompt for the scope file's approval rules in lab/staging; production refuses it (`scope/loader.py`, `tests/test_design_invariants.py`). |
| Evidence binding optional and off by default | **Mandatory.** "verified" is impossible without level 3+, a proof ref and verbatim quotes (`evidence/findings.py`, `tests/test_evidence.py`). |
| Free-text severity, no CVSS | **CVSS 4.0 vector field, validated** (`evidence/cvss.py`). |
| Broad egress allowlists (gists, raw GitHub, package registries, OAST services) | **Only the in-scope target and the configured LLM provider hosts** pass the proxy. Discovered hosts never widen scope; promotion is an explicit operator action (`scope/promotion.py`). |
| Policy as huge prose prompts | **Every rule is code with a test.** Prompts explain; they do not enforce. |
| Platform sprawl | One target type (web/API), one operator, local only. |
| Model-run shells inherit the whole environment, including API keys | No shell tool. Child processes get an **allowlisted environment**; provider keys and `REDLOOM_*` never pass (`hygiene.py`). |
| Runtime `npm install` | **No runtime installs**; a test scans `src/` for installer commands. |
| Web fetch silently retries without the proxy | Tools have **no direct path** to the network; there is no fallback (`tools/proxy_tools.py`). |
| Regex "safety floor" instead of real isolation | Isolation is structural: proxy-only egress, scope in the proxy, internal Docker network (M8). Regexes only help label content. |
| Untrusted framing opt-in and lost on compaction | **Always on, no switch**, a fresh nonce per result (`tools/output.py`); compaction must keep it (M6 design invariant). |
| Sub-agents without time budgets | **Every agent and sub-agent has a time and token budget** (M6 design invariant). |

## What Redloom adopts, and why

| Idea | Why it fits Redloom | Where |
|---|---|---|
| Evidence binding with proof levels, roles and verbatim quotes | Turns "the model says so" into something a client can check. | M3.5 (built) |
| Content-addressed, versioned evidence and an offline verifier | Reports can be checked later, by someone else, without Redloom running. | M3.5 (built) |
| Deterministic dedupe fingerprint | Cheap, explainable first pass before any LLM. | M3.5 (built); LLM duplicate check M6 |
| Discovered vs approved hosts | Recon finds hosts; only the operator widens scope. | M3.5 (built) |
| Goal decomposition, an event-driven planner that never executes, one-intent workers, intent admission checks | Bounded, traceable work; less wasted traffic against client systems. | M6 |
| Typed facts with source and verbatim evidence, scoped negatives, coverage frontier | Better authz testing with several identities; honest coverage reporting. | M6 |
| Identity diff tool, mutation leases | IDOR/BFLA with multiple test accounts; safe on stateful targets. | M6 |
| Settlement wrap-up, steer before next tool call, ask_operator, side questions | Hybrid mode where the operator stays in charge without stopping the run. | M6–M7 |
| Closed-question approval judge where code decides | The LLM may only add caution; it can never approve on its own. | M7 |
| Static system prompt, compaction digests, model failover and usage ledger | Cost and reliability. | M5–M6 |
| Per-run internal network, DNS only in the proxy, never-list, egress log the engine cannot write | Containment that does not depend on the model behaving. | M8 |

## Secondary sources

| # | Source | Date | Author | Fetch status |
|---|---|---|---|---|
| CSA | "Trojanized Offensive AI Tooling: The ARTEX Docker Backdoor", Cloud Security Alliance AI Safety Initiative. https://labs.cloudsecurityalliance.org/research/csa-research-note-trojanized-offensive-ai-tooling-20261106-c/ | 2026-11-06 | CSA AI Safety Initiative | Full text read |
| RL | "Threat Researcher's Notebook: Detection Strategies for ARTEX and Related Forks", ReversingLabs. https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks | 2026-11-18 | Robert Simmons | Body read verbatim up to the IOC section |
| BC | "FBI warns ARTEX AI hacking tool is powering global cyberattacks", BleepingComputer. https://www.bleepingcomputer.com/news/security/fbi-warns-artex-ai-hacking-tool-is-powering-global-cyberattacks/ | 2026-11-15 | Lawrence Abrams | Full text read |

What the secondary sources add:

- RL and BC report that the original repository was removed on 2026-10-08. How the repository linked above relates to that removed upstream is not established in these notes.
- CSA reports that a popular fork changed one line in its compose file to pull a **backdoored Docker image** that gave root command execution "without any visible change to application source". Reading a fork's source would not have revealed it.
- BC reports an FBI FLASH advisory on ARTEX being used in global intrusions; RL documents detection strategies for ARTEX "and related forks".
- CSA describes a planner/worker split, a dual graph and an approval queue running inside the same application, and notes that queue is no defence against a console compromise. RL describes an embedded MITM proxy and console database.

## Lessons from the abuse and the trojanized fork (applied to Redloom)

1. **Console exposure.** CSA counted 1,645 internet-facing consoles; RL confirmed 969 live ones. Redloom binds its API to `127.0.0.1`, has no internet-exposed console and no first-visit setup password, and authenticates its local API with a per-run token.
2. **Image provenance.** The backdoor arrived through a one-line image swap. Redloom builds images locally from its own Dockerfile with base images pinned by digest, and tells users never to pull "Redloom" images from anywhere else.
3. **An approval queue is not a security boundary** if it runs in the process an attacker controls. Redloom's hard limits (scope, kill switch, rate) live in the proxy, outside the agent loop.
4. **Detectability is not something to engineer away.** Redloom implements no evasion and makes its traffic identifiable (configurable `User-Agent` suffix / header in the scope file).
5. **Secrets at rest.** Run data stays in a local, git-ignored per-engagement directory; provider keys are kept out of `flows.db`, logs, tool output and export bundles.
