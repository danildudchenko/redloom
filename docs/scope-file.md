# Scope file

Redloom **refuses to run without a valid scope file**. The file defines what may be tested, under what authorization, and with which safety rules. The same file drives enforcement in the tool layer and in the proxy (see [architecture.md](architecture.md) §6–§7).

Example: [`examples/scope.example.yaml`](../examples/scope.example.yaml).

Status: format v1 is a **plan**. The loader and validator arrive in milestone M2 ([roadmap.md](roadmap.md)).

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
  - a CIDR wider than `/16`
  - an entry that matches every host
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
| `url: "https://app.example.test/api/"` | Same scheme, same host (case-insensitive, IDNA-normalised), same port (explicit, or the scheme default), and a path that starts with the given path **at a segment boundary**. `/api/` matches `/api/users` but not `/apiv2`. The query string is ignored. |
| `host: "app.example.test"` | Exact host. Optional `schemes` (default `[http, https]`) and `ports` (default: the scheme defaults 80 and 443). |
| `host: "*.example.test"` | Any subdomain at any depth. It does **not** match the apex `example.test` (list that separately). |
| `cidr: "10.10.0.0/24"` | Requests whose host is a **literal IP** inside the range. Hostnames are not resolved for this check in v1 (planned later, with DNS-rebinding care). |

Rules:

- **Out-of-scope wins.** A request is allowed only if it matches some in-scope entry **and** no out-of-scope entry.
- Matching is done on the URL the proxy actually forwards: absolute-form or `Host` for HTTP, and the `CONNECT` target or SNI plus `Host` for HTTPS. If they disagree (`Host` ≠ CONNECT target), the request is blocked.
- Each redirect hop is a separate request and is checked separately.
- Userinfo in URLs (`user@host`) is rejected.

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
```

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
