# Interceptor: why a proxy, options, decision, pitfalls

## Why a proxy at all

Redloom needs one chokepoint that every byte sent to the target passes through. That chokepoint gives:

1. **Hard scope enforcement in code.** Requests to hosts or URLs outside the scope file are blocked and logged before they leave the machine, whatever the LLM "decided". Redloom does not rely on prompts for scope. For comparison, Strix expresses scope in its prompt, and I did not find a code-level block in its repo (see [strix.md](strix.md) §6).
2. **Kill switch and pacing.** A single place to stop all traffic instantly and to enforce request-rate limits and approval gates on risky requests.
3. **Evidence.** Every request and response is stored with an ID and tagged with the agent and task that sent it. Findings must cite these flows (evidence binding).
4. **Pentester ergonomics.** The same history and replay workflow as Burp or Caido, exposed to agents as tools (list, view, replay, sitemap), and optionally mirrored into the pentester's own Burp.

Without a proxy, each tool (HTTP client, browser, CLI scanners) would need its own scope check and logging. That is easy to miss, and impossible for third-party binaries.

## Options considered

| Option | License | Programmable from Python | Fit | Notes |
|---|---|---|---|---|
| **mitmproxy** | MIT (https://github.com/mitmproxy/mitmproxy) | Native. Addons are Python classes hooking events (https://docs.mitmproxy.org/stable/addons/overview/) | **Chosen** | Can block, modify and record in-process. Upstream mode for Burp chaining. Fully embeddable, no licensing friction. |
| Caido | Proprietary. "Caido is not open source." (https://caido.io/pricing). Free Basic tier with limits (2 projects, no backups) | GraphQL API, public but "stability is not guaranteed as each release is likely to include changes to the schema" (https://docs.caido.io/app/concepts/graphql) | No | What Strix uses. A proprietary dependency with an unstable API, and its scope presets filter views rather than blocking traffic. Headless/CLI licence terms **unverified**. |
| Burp Suite Pro | Commercial EULA (https://portswigger.net/burp/eula/pro, April 2026) | Via extensions or PortSwigger's MCP server | Optional mode only | Cl. 2.3(j): "You shall not use the Software as part of any automated service offering to third parties." Cl. 2.3(e)(iii) forbids use "in connection with any continuous integration and/or continuous development pipelines". Use is for "Your internal business purposes" (2.1(a)). Consultancy is allowed "as part of a bespoke consultancy permitted under an Order" (Addendum B). Cannot be bundled. The user brings their own licence. |
| PortSwigger MCP server | GPLv3 (https://github.com/PortSwigger/mcp-server) | MCP over the network (default `127.0.0.1:9876`) | Later, optional | Exposes ~27 tools (send HTTP/1 and HTTP/2, proxy history, repeater, intruder, collaborator and scanner issues on Pro; exact names partly unverified). By default it asks for approval in Burp before sending requests or reading history. GPLv3 means Redloom must **only talk to it over the network and never copy its code**. |
| OWASP ZAP (ZAP by Checkmarx) | Apache-2.0 (https://github.com/zaproxy/zaproxy) | REST API with API key (https://www.zaproxy.org/docs/api/) | No (for now) | A good, licence-compatible option, but it is a heavy Java process and its API is oriented to its own scanner. Blocking out-of-scope traffic in-line is less direct than a mitmproxy addon. Could be a future alternative backend. |
| No proxy (per-tool hooks) | n/a | n/a | No | Cannot cover third-party binaries or the browser. No single evidence store. |

## Decision

**mitmproxy (`mitmdump`) is the built-in interceptor**, with a Redloom addon that:

- stores every flow in SQLite (request, response, timing, agent_id and task_id taken from an internal `X-Redloom-*` header that the addon **strips before forwarding**)
- enforces the scope file: out-of-scope requests are answered locally with a block response and logged, and never forwarded
- enforces the kill switch and rate limits, and holds requests that need approval
- exposes a small local API (bound to `127.0.0.1`, token-authenticated) used by the agent proxy tools

All agent, browser and tool traffic is pointed at it with `HTTP_PROXY` / `HTTPS_PROXY`. In Docker mode the sandbox network should have **no direct egress**, so a tool that ignores proxy env vars fails closed instead of bypassing scope. *(Design target for the Docker milestone. Not verified yet.)*

**Burp mode, stage 1:** upstream chaining, `mitmdump --mode upstream:http://127.0.0.1:8080` (https://docs.mitmproxy.org/stable/concepts/modes/: "mitmproxy supports both explicit HTTP and explicit HTTPS in upstream proxy mode"). Scope is still enforced by Redloom *before* the request reaches Burp, and all agent traffic also appears in the user's Burp history.

**Burp mode, later:** an optional backend that talks to the PortSwigger MCP server over the network. Users must follow their Burp EULA.

## Pitfalls and how Redloom handles them

| Pitfall | Detail | Handling |
|---|---|---|
| Burp re-signs TLS in upstream mode | mitmproxy → Burp → target, so mitmproxy sees Burp's certificate | Option A (preferred): trust Burp's CA with `ssl_verify_upstream_trusted_ca=<burp-ca.pem>`. Option B (documented, opt-in): `ssl_insecure=true` ("Do not verify upstream server SSL/TLS certificates", https://docs.mitmproxy.org/stable/concepts/options/), only for this mode. |
| Chromium ignores the system CA store on Linux | Chromium "uses the NSS Shared DB" (https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md). That it ignores `/etc/ssl/certs` is inferred from this, not stated explicitly | Import the mitmproxy CA into NSS with `certutil -A -t "C,," -n redloom-mitm -i ca.pem -d sql:<nssdb>`, **and** run `update-ca-certificates` for curl, Python and other tools. |
| NSS db path changed | "Since M146, Chromium defaults to $HOME/.local/share/pki/nssdb ... If you still have an existing $HOME/.pki/nssdb database, Chromium will use that instead." (same doc) | Strix uses `~/.pki/nssdb`. Redloom creates the DB at the path matching the installed Chromium version, or at both paths, and verifies at startup with a test request. |
| HTTP/3 not intercepted | "Mitmproxy's HTTP/3 functionality is available in reverse proxy, local and WireGuard mode" (https://docs.mitmproxy.org/stable/concepts/protocols/), so not regular or upstream mode (inference from that list). Chrome's verifier also treats local trust differently for QUIC (<https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/faq.md>; Linux applicability unverified) | Launch Chromium with `--disable-quic`. Browsers normally fall back to HTTP/2 or 1.1 through an HTTP proxy anyway. Block UDP/443 egress in the sandbox. |
| WebSocket replay | "Client or server replay is not possible yet" (protocols doc) | WS frames are recorded. Replay is not supported, and the replay tool says so. |
| Proxy-unaware tools | Some binaries ignore `HTTP(S)_PROXY` | Docker network without direct egress (fail closed). Locally (non-Docker) this is a documented limitation. |
| Internal tag header leaking | The tag must never reach the target | The addon strips it in the `request` hook before scope and forward. A test asserts it is absent upstream. |
| Throughput | mitmproxy is Python | Fine for agent-paced traffic (tens of requests per second). Not intended for high-rate fuzzing, which needs an approval gate anyway. |
| CA key secrecy | The mitmproxy CA can sign any host | A per-install CA stored outside the repo, never committed. Docs explain how to remove it from trust stores after an engagement. |
