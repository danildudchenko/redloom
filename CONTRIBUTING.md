# Contributing

Thanks for your interest. Redloom is pre-alpha and maintained by one person, so please open an issue to discuss anything non-trivial before writing code.

## Ground rules

- **Authorized testing only.** Tests and demos must target only local, intentionally vulnerable apps you run yourself (for example OWASP Juice Shop in Docker) or local test servers started by the test suite. Never use third-party hosts.
- **Scope enforcement in code is non-negotiable.** Changes must not weaken the scope matcher, the proxy block, the kill switch, or the approval gates. Changes that touch them need tests.
- **No runtime installs.** Do not add tools that install packages or run arbitrary shell commands at runtime. New tools are pinned at build time and exposed through narrow, scope-checked wrappers.
- **Target data is untrusted.** Anything derived from target responses must go through the untrusted-content wrapper before reaching a model.
- **Out of scope:** malware, AV/EDR evasion, C2, persistence, credential theft from end users, and anything aimed at people rather than the authorized target.
- **No secrets or real target data** in commits, issues, fixtures or screenshots. Use `.env` (git-ignored) and synthetic fixtures.

## Third-party code

- **Strix** (https://github.com/usestrix/strix, Apache-2.0): code may be reused only when it clearly works and is worth it. Keep the original license header and copyright notice, add a prominent "modified by Redloom" note to changed files, and add an entry to `NOTICE`. Do not use the Strix name or branding.
- **ARTEX** (AGPL-3.0) **and its engine and forks**: do not clone, download, build or run any of it, and do not copy code, prompts or text. Design ideas come only from `docs/research/artex-design-notes.md` (the owner's read-only review plus published secondary sources). Docs may link the reviewed repository; never link releases, binaries, Docker images or forks.
- **PortSwigger MCP server** (GPLv3): talk to it over the network only. Never copy its code.
- New dependencies must have a licence compatible with Apache-2.0 and must be pinned in the lockfile.

## Development

```bash
uv sync                 # Python 3.12+ (mitmproxy 12.x needs it)
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

- Branch names: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `ci/<topic>`.
- Keep pull requests small and focused, with tests.
- Commit messages: short imperative summary, with a body explaining *why*.

## Licence

By contributing, you agree that your contributions are licensed under the Apache License 2.0 (see `LICENSE`, section 5).
