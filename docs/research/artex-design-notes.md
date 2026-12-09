# ARTEX: design notes from secondary sources

Status: research notes. **No ARTEX code, binary, image, package or fork was obtained, read or run while writing this, and none ever will be.** Everything below comes from three published secondary sources.

## Provenance and safety: why Redloom uses no ARTEX code

- **No trustworthy upstream exists.** RL and BleepingComputer report that the original developer removed the repository on 2026-10-08. CSA says only that the upstream "is no longer available". Every copy still in circulation is an unofficial fork or backup whose provenance cannot be verified.
- **A popular fork was trojanized.** CSA (2026-11-06) reports that a fork changed one line in its compose file so that it pulled a backdoored Docker Hub image. That image gave root command execution through a hidden routine in the login handler, "without any visible change to application source". Reading a fork's source would therefore not have revealed it.
- **The tool was abused in real attacks.** BleepingComputer (2026-11-15) reports an FBI FLASH advisory on ARTEX being used in global intrusions. RL documents detection strategies for ARTEX "and related forks".
- **License is unknown.** None of the three sources names a license. The Redloom brief notes "likely AGPL-3.0", which is **unverified**. CSA quotes a usage restriction ("personal learning, code research, and local technical validation") from an *unvetted backup* README, which is not a license grant. Copying code of unknown license into an Apache-2.0 project is not acceptable.
- **Reputation.** Redloom is a portfolio tool for authorized testing. It must be clearly separate from a tool known for criminal use.

Rule for this repo: ideas may be re-implemented from scratch based on the public descriptions below. No code, configs, prompts, screenshots or names of forks.

## Sources

| # | Source | Date | Author | Fetch status |
|---|---|---|---|---|
| CSA | "Trojanized Offensive AI Tooling: The ARTEX Docker Backdoor", Cloud Security Alliance AI Safety Initiative. https://labs.cloudsecurityalliance.org/research/csa-research-note-trojanized-offensive-ai-tooling-20261106-c/ | 2026-11-06 | CSA AI Safety Initiative | Full text read |
| RL | "Threat Researcher's Notebook: Detection Strategies for ARTEX and Related Forks", ReversingLabs. https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks | 2026-11-18 | Robert Simmons | Body read verbatim up to the IOC section |
| BC | "FBI warns ARTEX AI hacking tool is powering global cyberattacks", BleepingComputer. https://www.bleepingcomputer.com/news/security/fbi-warns-artex-ai-hacking-tool-is-powering-global-cyberattacks/ | 2026-11-15 | Lawrence Abrams | Full text read |

Caveats:
- CSA's architecture description is based on an **unvetted third-party backup** of the source, not the upstream.
- RL's description is based on **binary analysis** of the compiled engine and forks.
- CSA says the backend store is PostgreSQL, while RL reports an embedded SQLite console DB. The sources do not reconcile this.

## Timeline check (claims in the Redloom brief)

| Claim | Status |
|---|---|
| Repo taken down Oct 2026 | **Supported**: RL and BC give 2026-10-08. |
| FBI FLASH alert Nov 13, 2026 | **Partly supported**: BC (Nov 15) says it was "released Friday", which would be Nov 13. Inferred, not stated as a date. |
| PSA Dec 5, 2026 | **Unverified**: not mentioned in any of the three sources. |
| Trojanized Docker image in a popular fork | **Supported** by CSA (fork reported at "2,449 stars and more than 600 forks", roughly 9,000 image pulls). |
| License AGPL-3.0 | **Unverified**: no source names a license. |

## Design ideas as described in the sources

| Idea | What the sources say | Source |
|---|---|---|
| **Planner / worker split** | "A planner agent generates attack 'intents' and maintains a shared task list across wake-ups, and multiple worker agents execute those intents using Bash and HTTP tools." RL: "planner and worker agents run tasks in parallel across targets". BC: goals and tasks are converted "into commands executed by specialized AI agents". | CSA, RL, BC |
| **Shared asset graph** | "a dual graph: an asset graph shared across tasks and a per-task exploration graph that tracks goals, facts, and findings." | CSA |
| **Approval queue** | "an approval queue for intercepting tool calls". CSA notes it runs inside the same (compromisable) application, so it is no defence against a console compromise. | CSA |
| **Built-in MITM proxy that records traffic** | CSA mentions a man-in-the-middle proxy recording HTTP traffic. RL says it "embeds a MITM proxy, PTY driver, the ProjectDiscovery recon suite, and an embedded SQLite console DB." | CSA, RL |
| **Multi-provider LLM** | Anthropic and OpenAI (CSA). BC lists Claude, GPT, DeepSeek, GLM, Grok and Kimi. | CSA, BC |
| **Skills and MCP** | Mountable skills from a local directory and remote MCP servers. | CSA |
| **Single binary + web console** | Go single binary with an embedded web frontend. JWT auth with the admin password set on first visit to `/setup`. | CSA, RL |
| **Stop-and-go cadence** | RL observes activity in "tight clusters" separated by "brief processing delays", which reflects the LLM loop. This is an observed behaviour, **not** a designed pacing feature. | RL |

## Ideas in the Redloom brief that the sources do *not* describe

The brief lists these as ARTEX ideas. **None of the three sources describes them**:

- a **retester** role
- **evidence-bound verification** ("a finding is verified only when a bound proof/response and verbatim evidence quotes support it")
- **token / turn budgets**
- a **noise governor / request pacing**

Their attribution to ARTEX is therefore **unverified**. They are still good ideas, and Redloom adopts them as **its own design goals**, without claiming they come from ARTEX. Strix independently implements related pieces: budgets (`core/hooks.py`) and binding findings to proxy request IDs (`tools/reporting/tool.py`). See [strix.md](strix.md).

## Lessons from the abuse and the trojanized fork (applied to Redloom)

These are lessons drawn from what the sources describe, not ARTEX features:

1. **Console exposure**: CSA counted 1,645 internet-facing consoles, and RL confirmed 969 live ones via favicon pivot. Redloom therefore binds its UI and API to `127.0.0.1` by default, has no internet-exposed console and no first-visit `/setup` password flow, and authenticates its local API with a token.
2. **Image provenance**: the backdoor arrived through a one-line image swap in a compose file. Redloom therefore builds its images locally from its own Dockerfile and pins base images by digest. Users are told never to pull "Redloom" images from anywhere else.
3. **The approval queue is not a security boundary** if it runs in the same process an attacker controls. Redloom's hard limits (scope, kill switch, rate) are enforced in the proxy layer, separate from the agent loop, and the approval gate is an additional layer.
4. **Detectability is not something to engineer away.** RL lists the behavioural cadence, default Go UAs and recon bursts as detection signals. Redloom does **not** implement any evasion of such detection. Redloom traffic should be identifiable to the client's defenders (configurable `User-Agent` / header tag, documented in the scope file).
5. **Secrets at rest**: CSA notes that instances store asset graphs, unremediated findings, credentials and session tokens. Redloom keeps run data in a local per-engagement directory, excluded from git, and documents how to wipe it after an engagement.
