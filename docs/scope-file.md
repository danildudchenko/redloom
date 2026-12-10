# Scope file

Redloom **refuses to run without a valid scope file**. The file defines what may be tested, under what authorization, and with which safety rules. The same file drives enforcement in the tool layer and in the proxy (see [architecture.md](architecture.md) §6–§7).

Example: [`examples/scope.example.yaml`](../examples/scope.example.yaml).

Status: format v1. The loader, validator and matcher are implemented in `src/redloom/scope/` (milestone M2). Proxy-side enforcement arrives in M3.

Manual checks:

```bash
redloom scope validate scope.yaml                 # VALID, or every refusal reason
redloom scope check scope.yaml https://host/path  # ALLOWED / BLOCKED with the rule or reason
redloom scope check scope.yaml https://host/ --resolved-ip 10.0.0.5   # include the DNS check
```

## Refusal conditions

`redloom run` exits with a non-zero code and a clear message if:

- no `--scope` is given or the file does not exist
- YAML is invalid or does not match the schema (unknown keys are errors, not warnings)
- `version` is not supported
- `engagement.authorization.statement`, `reference` or `authorized_by` is empty
- today is outside `valid_from`..`valid_until`
- `targets.in_scope` is empty
- an in-scope entry is broader than allowed:
  - a bare `*`
  - a TLD wildcard such as `*.com`
  - a CIDR wider than `/16` (IPv6: wider than `/112`, the same address count)
  - a wildcard anywhere except as the whole first label (`api.*.example.test`)
- any entry is malformed. Examples: a URL with a query string, fragment or userinfo; a non-http(s) scheme; a non-canonical numeric host; a CIDR with host bits set
- `rules.approval.mode: allow` with `environment: production`
- an identity references a `value_env` variable that is not set (warning; the identity is disabled)

## Fields

### `version` (required)
Must be `1`.

### `engagement` (required)

| Key | Required | Notes |
|---|---|---|
| `name` | yes | Shown in UI and reports. |
| `client` | no | Free text. Keep real client names out of anything you share. |
| `environment` | yes | `lab`, `staging` or `production`. Changes defaults: production enables stricter approval defaults and refuses `approval.mode: allow`. |
| `authorization.statement` | yes | Plain-language description of the authorization. Copied into the run record and report appendix. |
| `authorization.reference` | yes | Contract, SOW or ticket ID. |
| `authorization.authorized_by` | yes | Person or role that granted authorization. |
| `authorization.valid_from` / `valid_until` | yes | ISO dates, inclusive. Checked at start and again on resume. |

### `targets` (required)

`in_scope` and `out_of_scope` are lists of entries. Each entry has exactly one of `url`, `host` or `cidr`.

| Entry | Matches |
|---|---|
| `url: "https://app.example.test/api/"` | Same scheme, same host (case-insensitive), same port (explicit, or the scheme default), and a path that starts with the given path **at a segment boundary**. `/api/` matches `/api` and `/api/users` but not `/apiv2`. The query string is ignored. |
| `host: "app.example.test"` | Exact host. Optional `schemes` (default `[http, https]`) and `ports`. Without `ports`, only each scheme's default port is allowed (80 for http, 443 for https). |
| `host: "*.example.test"` | Any subdomain at any depth. It does **not** match the apex `example.test` (list that separately). |
| `host: "192.0.2.10"` / `host: "[2001:db8::10]"` | One IP address. Use canonical dotted-decimal IPv4, or bracketed IPv6. |
| `cidr: "10.10.0.0/24"` | Requests whose host is a **literal IP** inside the range. The same port and scheme defaults as `host` apply. Also used by the DNS check below. |

Rules:

- **Out-of-scope wins.** A request is allowed only if it matches some in-scope entry **and** no out-of-scope entry.
- Matching is done on the URL the proxy actually forwards: absolute-form or `Host` for HTTP, and the `CONNECT` target or SNI plus `Host` for HTTPS. If they disagree (`Host` ≠ CONNECT target), the request is blocked.
- Each redirect hop is a separate request and is checked separately.
- Userinfo in URLs (`user@host`) is rejected.
- **Out-of-scope entries are interpreted broadly.**
  - An out-of-scope `host` or `cidr` entry without `ports`/`schemes` blocks every port and scheme.
  - An out-of-scope `url` entry blocks both http and https. If the URL has an explicit non-default port, the block applies only to that port.
- **Paths.**
  - Requests are matched against every plausible server-side reading of the path. That means raw, with `%2e`/`%2f`/percent-escapes decoded, with repeated slashes merged, and with `.`/`..` segments resolved.
  - An out-of-scope prefix blocks if **any** reading matches, compared case-insensitively.
  - An in-scope `url` prefix allows only if **every** reading matches, compared case-sensitively.
- **Strict URL parsing.** Anything ambiguous is blocked, never guessed. The parser is `src/redloom/scope/urls.py`, shared by the tools and the proxy.
  - Non-ASCII hostnames are refused: write IDNs in punycode (`xn--…`) in the scope file. Requests are compared in punycode, so a lookalike such as Cyrillic `а` never equals `a`.
  - Numeric hosts must be canonical dotted-decimal: `2130706433`, `0177.0.0.1`, `0x7f.0.0.1` and `127.1` are refused.
  - IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is treated as the IPv4 address.
  - Backslashes, control characters, whitespace, percent-encoded hosts, IPv6 zone IDs and empty labels are refused.
  - One trailing dot is the same name (`allowed.test.` = `allowed.test`).

### `rules` (optional; defaults shown)

```yaml
rules:
  rate_limit: {requests_per_second: 5, burst: 10, max_concurrency: 4}
  request_budget: 20000
  approval:
    mode: ask              # ask | block | allow
    timeout_seconds: 300
    require_for:
      methods: []          # production default: [POST, PUT, PATCH, DELETE]
      paths: []            # glob patterns on path
      max_body_bytes: 65536
  forbidden: []            # list of {methods, paths}; always blocked
  dns:
    block_private_resolution: true
```

- `dns.block_private_resolution`: when the proxy connects, it checks the IP that the hostname resolved to (`ScopeMatcher.check_resolved`).
  - The connection is **blocked** if that IP is in an out-of-scope `cidr`/IP entry.
  - With this option on (the default), it is also blocked when an in-scope **hostname** resolves to a loopback, private, link-local or reserved address that no in-scope IP/CIDR entry covers. This guards against DNS rebinding and requests to cloud metadata such as `169.254.169.254`.
  - `localhost` and `*.localhost` may resolve to loopback.
  - For labs where internal names resolve to private IPs, add those IPs or CIDRs to `in_scope`, or set this option to `false`. Out-of-scope ranges are enforced either way. `redloom run` and `redloom proxy` print a warning at startup when it is `false`.
  - The proxy applies this at connection time: it resolves the hostname itself, checks each answer and pins the connection to the IP that passed. The tool-layer pre-check and `redloom scope check` (without `--resolved-ip`) do not resolve DNS; the proxy is the enforcement point. In upstream (Burp) mode, Burp resolves the name, so this check cannot apply there.

- Path patterns in `require_for.paths` and `forbidden` are shell-style globs on the path without the query string. `*` also matches `/`. They are matched case-insensitively against every interpretation of the path (decoded `%2e`/`%2f`, collapsed slashes, dot segments removed); if any interpretation matches, the rule applies.
- Requests that match `require_for` (any listed method, any listed path pattern, or a body larger than `max_body_bytes`) go to the approval gate.
- Requests that match `forbidden` are blocked outright, even if the operator would approve them. This is meant for actions the client said must never happen.
- With `environment: production`, if `require_for.methods` is not set it defaults to all state-changing methods.

### `identification` (optional)

This adds a User-Agent suffix and/or a fixed header to every request, so the client's defenders can identify Redloom traffic. It is strongly recommended for all real engagements.

### `identities` (optional)

These are test accounts used for authenticated and multi-role testing (authz/IDOR hunters need at least two).

| Key | Notes |
|---|---|
| `name` | Unique short name. Agents refer to identities by name only. |
| `role` | Free text (for example `customer`, `admin`, `tenant-a`). Used by hunters to plan authz checks. |
| `auth.type` | `header` or `cookie` in v1. Login flows are planned for later. |
| `auth.header` / `auth.cookie` | Name of the header or cookie. |
| `auth.value_env` | Name of the environment variable that holds the secret. The **secret never appears in the scope file**, in prompts, or in agent context. The tool layer injects it at send time, and stored flows redact it in agent-visible views. |

## Changing scope during a run

Agents cannot change scope (`scope_rules()` is read-only). The operator can edit the file and run `/scope reload`. The new file is validated with the same rules, and the change is logged with a diff in the run record. A reload that fails validation keeps the old scope.
