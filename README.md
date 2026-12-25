# npm-mcp-server

Nginx Proxy Manager (NPM) control as an MCP server. Exposes NPM's REST API as
52 strictly-typed read/write tools (proxy hosts, redirection hosts, dead hosts,
TCP/UDP streams, certificates, access lists, users, global settings, audit log)
so an MCP client can manage the proxy without raw curl. The former generic
`npm_get` raw-API tool was removed (issue #2) — see
[Migration: npm_get removal](#migration-npm_get-removal-issue-2).

One server, one image — the transport is chosen at runtime:

- **stdio** (default): for local MCP clients (Hermes Agent, Claude Desktop, ...).
- **streamable HTTP**: for container deployments behind a reverse proxy, with
  bearer-token auth and an open `/health` endpoint.

Credentials are read from the process environment or an env file at runtime
(default `~/.hermes/.env`); nothing is hardcoded. Bundled agent guidance ships
in [`skills/`](skills/README.md) and the full endpoint reference in
[`docs/API-REFERENCE.md`](docs/API-REFERENCE.md); both are included in the
Docker image, and the skills are exposed to agents as MCP resources
(`skill://<name>` — see [Skills](#skills) below).

## Env vars

| Var | Default | Meaning |
|-----|---------|---------|
| `NPM_API_BASE_URL` | — | NPM base URL without `/api`, e.g. `https://npm.example.com`. Prefer `https://`. |
| `NPM_API_EMAIL` | — | NPM admin email. |
| `NPM_API_PASSWORD` | — | NPM admin password. |
| `NPM_API_VERIFY_SSL` | `true` | Set `false` to skip upstream TLS verification (self-signed / local NPM). |
| `NPM_API_TIMEOUT_SECONDS` | `30` | Upstream HTTP client timeout in seconds. Validated positive integer, 1–3600; invalid values fail startup with a clear error. Certificate create/renew use an explicit longer floor (`max(configured, 120)`). |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. |
| `MCP_HOST` | `0.0.0.0` | HTTP-mode listen address. |
| `MCP_PORT` | `8080` | HTTP-mode listen port. MCP endpoint is served at `/mcp`. |
| `API_ACCESS_TOKEN` | — | **Required in HTTP mode**, minimum 32 characters. Bearer key for all `/mcp` requests. |
| `MCP_HTTP_MAX_BODY_BYTES` | `4194304` (4 MiB) | HTTP request body size limit in bytes (1–67108864). Enforced for Content-Length and chunked bodies before parsing; oversized requests get a structured `413` (`error_type: payload_too_large`). Invalid values fail startup. |
| `MCP_ALLOWED_HOSTS` | — | Comma-separated allowed `Host` header values (exact, or `host:*` wildcard-port). Setting either this or `MCP_ALLOWED_ORIGINS` enables SDK DNS-rebinding protection; unset keeps it disabled for plain reverse-proxy deployments. |
| `MCP_ALLOWED_ORIGINS` | — | Comma-separated allowed `Origin` values (exact, or `origin:*` wildcard-port). Absent `Origin` (non-browser MCP clients) is accepted. Bad Host → `421`, bad Origin → `403`. |
| `MCP_TOOLS_ALLOW` | — | Comma-separated allowlist of tool names or fnmatch globs (`*`); all others are hidden. |
| `MCP_TOOLS_DENY` | — | Comma-separated denylist of tool names or fnmatch globs (`*`); matching tools are hidden. Deny wins over allow. |
| `MCP_TOOLS_POLICY_STRICT` | `true` | `false` downgrades malformed/unmatched policy patterns from a startup failure to a warning (compatibility option). |
| `NPM_READ_ONLY` | `false` | `true` hides write tools (per the `readOnlyHint` annotation catalogue) from `tools/list` and `npm_discover`, and blocks them at dispatch with a structured error. |
| `MCP_META_TOOLS` | `false` | `true` exposes a collapsed two-tool surface (`npm_discover` + `npm_call`) instead of the 52 typed tools. See [Meta-tool mode](#meta-tool-mode). |

The server authenticates against NPM's `/api/tokens` and caches the returned
JWT. When the token carries an `exp` claim, cache expiry follows it (minus a
30-second refresh margin, so the token is renewed shortly *before* expiry);
absent/invalid `exp` falls back to a bounded 10-minute TTL. Login is
thread-safe, and a stale token triggers exactly one bounded re-login retry on
`401`/`403` (ambiguous transport failures are never repeated).

### Generating the bearer key

```bash
openssl rand -hex 32
```

HTTP mode refuses to start when `API_ACCESS_TOKEN` is missing or shorter than
32 characters. Unauthenticated requests get a structured `401` JSON error
(`error_type: unauthorized`), never a crash. `GET /health` is unauthenticated
and intended for container healthchecks.

### Tool policy

`MCP_TOOLS_ALLOW` / `MCP_TOOLS_DENY` select tools by **case-sensitive fnmatch
globs** — plain names keep working exactly as before, and `*` (also `?` and
`[seq]`) selects groups. The policy is evaluated against the canonical tool
catalogue at startup, *before* anything is advertised, and the same effective
policy applies in typed mode, `npm_discover` and `npm_call` (in meta mode a
policy-excluded tool is hidden from discovery and `npm_call` rejects it with a
structured `tool_not_allowed` error). Deny always wins over allow.

**Filtering order** (documented, deterministic):

1. Startup validation of policy patterns (below).
2. `NPM_READ_ONLY=true` hides write tools — classification comes from the
   `readOnlyHint` entry in the annotation catalogue (`server.py`), snapshotted
   at import; hidden writes are absent from `tools/list` and `npm_discover`
   and blocked at dispatch. The flag unset/`false` changes nothing.
3. `MCP_TOOLS_ALLOW` / `MCP_TOOLS_DENY` glob filtering.

A hidden tool is never discoverable or callable in any mode; `npm_call` on a
write that is both read-only-hidden and policy-denied reports `read_only`
(step 2 precedes step 3).

**Validation:** patterns that are malformed (unclosed `[` character class) or
match no catalogued tool fail startup with a clear error — a typo in a deny
rule can never fail open silently. Set `MCP_TOOLS_POLICY_STRICT=false` for the
explicit compatibility option: problems downgrade to stderr warnings (the
allow list still applies, so an unmatched allow hides everything — never
weakens a deny).

**Meta-tools:** `npm_discover`/`npm_call` stay registered under an allow list
of catalogued names; only a deny (exact or glob) excludes them. Denying both
(`MCP_TOOLS_DENY=npm_*`) leaves an intentionally empty surface.

Examples:

```bash
# Read-only group: advertise only list tools (meta names stay for dispatch).
MCP_TOOLS_ALLOW="npm_list_*" python server.py

# Deny deletes (and nothing else): everything except npm_delete_* is served.
MCP_TOOLS_DENY="npm_delete_*" python server.py

# Limit proxy-host management to its read/create tools:
MCP_TOOLS_ALLOW="npm_list_proxy_hosts,npm_get_proxy_host,npm_create_proxy_host" python server.py
MCP_TOOLS_ALLOW="npm_*proxy_host*" python server.py   # same idea as a glob

# Read-only deployment: writes hidden from discovery AND blocked at dispatch.
NPM_READ_ONLY=true python server.py
```

## Migration: npm_get removal (issue #2)

**Breaking change.** The generic raw-API tool `npm_get(path)` was removed from
the public catalogue (53 → 52 tools). It accepted any relative NPM API path,
which duplicated typed tools, bypassed per-tool policy granularity, and
encouraged reaching for raw paths instead of purpose-built tools. There is no
replacement generic route: if an endpoint is uncovered, add a dedicated typed
tool with explicit validation, authorization classification and tests.

Neither mode advertises or dispatches `npm_get` anymore — an explicit
`npm_call(tool="npm_get")` returns an `unknown_tool` error with **no upstream
request**, and `MCP_TOOLS_ALLOW`/`MCP_TOOLS_DENY`/`NPM_READ_ONLY` cannot
re-enable it (removal is structural, not policy-driven). The internal upstream
GET helpers used by typed handlers are unchanged.

Migration to typed equivalents:

| Was | Use instead |
|-----|-------------|
| `npm_get("/settings")` | `npm_list_settings` |
| `npm_get("/users/me")` | `npm_get_user("me")` |
| `npm_get("/nginx/proxy-hosts")` | `npm_list_proxy_hosts` |
| `npm_get("/nginx/certificates/<id>")` | `npm_get_certificate(id)` |
| `npm_get("/audit-log")` | `npm_get_audit_log` |
| any other raw path | the typed tool for that domain, or a new dedicated tool |

## Response redaction (issue #2)

All upstream response data and error previews pass through a central recursive
redaction: values of known secret fields are replaced with `***` at any nesting
depth (objects and arrays), while ids, names, domains, statuses and error
messages are preserved as diagnostics. Masked field families include
`password`, `secret`, `token`, `private_key`, `certificate_key`,
`dns_provider_credentials`, `api_key`, `passphrase` and `auth_secret` (exact
names, case-insensitive, plus `*_secret`/`*_token`/`*_password`/
`*_credentials`/`*_key` suffixes). The server's own login credentials and the
bearer token never appear in tool results, error envelopes or logs — in typed
and meta mode alike.

## Run (stdio)

```bash
pip install -r requirements.txt
python server.py            # MCP_TRANSPORT=stdio by default
```

Requires Python 3.10+ and mcp SDK 2.x (`mcp.server.mcpserver.MCPServer`).

Example — Hermes Agent (`~/.hermes/config.yaml`):

```yaml
mcp_servers:
  nginx-proxy-manager:
    command: /path/to/venv/bin/python
    args:
      - /abs/path/to/npm-mcp-server/server.py
```

Example — Claude Desktop:

```json
{
  "mcpServers": {
    "npm": {
      "command": "python",
      "args": ["/abs/path/to/npm-mcp-server/server.py"]
    }
  }
}
```

## Docker

```bash
docker build -t npm-mcp-server .
docker run --rm -i npm-mcp-server            # stdio variant
```

HTTP variant (what the Portainer stack uses):

```bash
docker run --rm -p 8080:8080 \
  -e MCP_TRANSPORT=http \
  -e API_ACCESS_TOKEN="$(openssl rand -hex 32)" \
  -e NPM_API_BASE_URL=https://npm.example.com \
  -e NPM_API_EMAIL=you@example.com \
  -e NPM_API_PASSWORD=*** \
  npm-mcp-server
```

### Portainer stack

See [`docker-compose.yml`](docker-compose.yml) — paste it into a Portainer
stack and set the `${...}` values in the stack's environment section. The
image is `ghcr.io/fergnet-ca/npm-mcp-server:2026.12.00` (also `:latest`).

**Behind a reverse proxy:** the container serves plain HTTP on `MCP_PORT`;
terminate TLS at your proxy (e.g. Cloudflare origin certificates) and forward
to the container's `/mcp` path. DNS-rebinding protection is disabled by
default because the public `Host` header belongs to the proxy; the bearer
token is the actual gate. Point MCP clients at `https://<proxy-host>/mcp`.

**Trusted reverse-proxy configuration (issue #6).** For deployments where the
proxy hostname is known, enable SDK Host/Origin validation instead of leaving
rebinding protection globally off:

```bash
# NPM-managed proxy: allow the public hostname on any proxy port.
MCP_ALLOWED_HOSTS="npm.example.com:*" python server.py
# Cloudflare Access in front of NPM: allow the Access hostname and origins.
MCP_ALLOWED_HOSTS="npm.example.com:*,access.example.com:*" \
MCP_ALLOWED_ORIGINS="https://npm.example.com,https://access.example.com" \
  python server.py
```

Entries are exact matches or `:*` wildcard-port patterns. Bad `Host` → `421`,
bad `Origin` → `403`; an **absent** `Origin` is accepted (non-browser MCP
clients such as the Hermes Agent and SDK clients do not send one). Bearer auth
stays constant-time (`secrets.compare_digest`) and `GET /health` stays open,
minimal and independent — no new unauthenticated public path is introduced.

**Cloudflare Access vs native bearer auth.** When Cloudflare Access fronts the
proxy, it terminates its own OAuth-style auth (CF JWT / Access cookie) before
requests reach this container; that is *upstream* authentication of the user.
The server's native `API_ACCESS_TOKEN` bearer auth is a separate, mandatory
gate for every `/mcp` request and is never replaced by Access headers — do not
trust spoofable `Forwarded`/`X-Forwarded-*` headers from arbitrary peers as an
auth or host-validation substitute.

## Skills

`skills/` contains per-domain usage guidance (proxy hosts, streams,
certificates, access lists, users, settings, audit logs) plus an index in
`skills/README.md`. It is bundled inside the image and **exposed as MCP
resources** so connected agents can load the right guidance before calling
tools:

- Call `resources/list` to enumerate every skill resource.
- Read `skill://index` for the index, then the resource for the domain you
  are about to work in (e.g. `skill://proxy-hosts`, `skill://certificates`).
- Each resource is readable Markdown (`text/markdown`) drawn from the
  corresponding `skills/*.md` file.

Resources are only registered when the `skills/` directory sits next to
`server.py` — true for both the Docker image (`/app/skills`) and any git
clone. If it is missing, the server starts normally and simply advertises no
skill resources (a warning is printed to stderr).

## Meta-tool mode

Set `MCP_META_TOOLS=true` to replace the 52 typed tools with two meta-tools:

- **`npm_discover(query)`** — searches tool names and descriptions and returns
  the matching tools with their input schemas and annotation hints (compact
  JSON). An empty query returns the full catalog. Works with no NPM credentials
  configured (it is a pure schema lookup).
- **`npm_call(tool, args)`** — runs a catalogued tool by name. Arguments are
  validated against the tool's input schema (the SDK's own pydantic validation)
  before dispatch, and the structured result is returned unchanged. Unknown
  tool names return a structured error listing close matches.

The `skill://` resources are exposed exactly as in typed mode — read the
relevant skill before discovering/calling in that domain.

**When to use it:** MCP clients that load every tool schema into the model
context (Claude Desktop and similar). 52 schemas are a large fixed token cost;
two meta-tool schemas plus on-demand discovery are not. Clients with their own
deferral/loading mechanisms (e.g. Hermes Agent) don't need this mode — the
typed surface is cheaper for them to use directly.

`MCP_TOOLS_ALLOW` / `MCP_TOOLS_DENY` apply to the full catalog in meta mode
(globs included — see [Tool policy](#tool-policy)): policy-excluded tools are
hidden from `npm_discover` results and rejected by `npm_call` with a structured
`tool_not_allowed` error. An allow list of catalogued tool names keeps the two
meta-tools registered (they are only excluded by a deny, exact or glob).
`NPM_READ_ONLY=true` likewise hides write tools from `npm_discover` and blocks
them in `npm_call` dispatch.

```bash
MCP_META_TOOLS=true python server.py
```

## Update semantics

NPM `PUT` is a partial patch: unspecified fields are preserved. All update
tools send only the fields you pass. Known exceptions (also in the skills):
proxy-host `locations` replaces the whole set; access-list `items`/`clients`
replace; access-list `satisfy_any`/`pass_auth` only apply when `name` is in
the same request; `certificate_id: "new"` makes NPM issue an inline
Let's Encrypt certificate.

## Tool annotations

Every tool carries explicit MCP `ToolAnnotations` (`readOnlyHint`,
`destructiveHint`, `idempotentHint`, `openWorldHint`) from a single
per-tool catalogue in `server.py`. `tools/list` returns them in typed mode,
and `npm_discover` returns the same hints per catalogued tool in meta mode.
Classification is audited against the upstream NPM backend and a live
2.17.1 instance:

- **read** (`npm_list_*`, `npm_get_*`, status checks,
  `npm_test_http_challenge`): `readOnlyHint: true`, `idempotentHint: true`,
  `openWorldHint: true`
  — none of these mutate NPM configuration (the ACME test-http probe only
  checks domain reachability).
- **create / enable / renew**: `readOnlyHint: false`, `destructiveHint: false`,
  `idempotentHint: false` — each call writes a new record, flips state (and
  errors upstream when re-toggling the current state), or re-issues a
  certificate; none is idempotent without evidence.
- **update**: `readOnlyHint: false`, `destructiveHint: true`,
  `idempotentHint: false` — NPM `PUT` replaces set-shaped fields wholesale
  (`locations`, access-list `items`/`clients`, `roles`, `domain_names`).
- **delete / disable**: `readOnlyHint: false`, `destructiveHint: true`,
  `idempotentHint: false`.
- **`npm_call`** is conservatively marked non-read-only and destructive
  because runtime dispatch can execute any catalogued tool. **`npm_discover`**
  is read-only with `openWorldHint: false` (pure local catalogue lookup).

**Annotations drive the read-only policy, nothing else.** `readOnlyHint` is
the single source of truth for the write classification: `NPM_READ_ONLY=true`
hides/blocks exactly the tools whose catalogue entry says `readOnlyHint:
false` (snapshotted at import, so a runtime edit cannot re-enable a blocked
write). `MCP_TOOLS_ALLOW`/`MCP_TOOLS_DENY` filter by name/glob pattern and
never consult hints — a client that ignores hints cannot bypass either policy,
and a mis-set hint cannot weaken the pattern policy. Regression tests assert
the hints cannot drift from the naming-convention classification
(`WRITE_TOOL_PREFIXES`) and that hidden/denied tools stay uncallable.

## Expand relations

List/get tools that support NPM relation expansion accept `expand` as a
single relation, a comma-separated string, or a list of relations; values are
validated against the per-endpoint matrix below (duplicates are removed and
the result is encoded comma-separated for NPM). Unsupported relations are
rejected client-side — upstream answers them with a `500`. Validated against
the upstream backend source and a live NPM 2.17.1 instance:

| Resource | list | get | Relations |
|---|---|---|---|
| proxy hosts | `npm_list_proxy_hosts` | `npm_get_proxy_host` | `owner`, `access_list`, `certificate` |
| certificates | `npm_list_certificates` | `npm_get_certificate` | `owner`, `proxy_hosts`, `redirection_hosts`, `dead_hosts`, `streams` |
| access lists | `npm_list_access_lists` | `npm_get_access_list` | `owner`, `items`, `clients` (+ `proxy_hosts` on get only) |
| redirection hosts | `npm_list_redirection_hosts` | `npm_get_redirection_host` | `owner`, `certificate` |
| dead hosts | `npm_list_dead_hosts` | `npm_get_dead_host` | `owner`, `certificate` |
| streams | `npm_list_streams` | `npm_get_stream` | `owner`, `certificate` |
| users | `npm_list_users` | `npm_get_user` | `permissions` |
| audit log | `npm_get_audit_log` | — | `user` |

Settings, reports and DNS providers have no upstream expansion, so their tools
advertise none. Example: `npm_list_proxy_hosts(expand=["owner", "certificate"])`
or `npm_get_access_list(id=3, expand="items,clients,proxy_hosts")`. Expanded
related objects ride along in the normal `data` envelope; secret-bearing fields
at any depth (access-list item passwords, certificate `meta` credentials, user
auth secrets) are masked by the central redaction described above.

## Compatibility notes

Verified against a live NPM 2.17.1 instance: streams, users, DNS providers,
proxy/redirection/dead hosts, access lists, certificates, global settings
(including `trust_forwarded_proto`) and reports all work. One upstream
quirk worth knowing: NPM mounts the settings API at the top level
(`/api/settings`), not under `/nginx` — the settings tools target that
path.

## Architecture

The server is a Python package, `npm_mcp/`, with `server.py` kept as the
backwards-compatible entrypoint (issue #7). Both stdio and HTTP modes, every
environment variable, tool name, schema, resource URI and result shape are
unchanged by the split; the golden contract suite (`tests/test_contract_golden.py`)
pins them.

| Module | Responsibility |
| --- | --- |
| `config.py` | Constants and environment parsing (timeouts, body limits, tool-policy env readers) |
| `types.py` | Shared `Literal`/typing aliases used by tool signatures |
| `annotations.py` | Issue #1 `TOOL_ANNOTATIONS` catalogue + issue #5 write-tool snapshot |
| `redaction.py` | Issue #2 recursive secret redaction chokepoints |
| `validation.py` | Pure payload builders/validators for every NPM domain |
| `state.py` | Per-build mutable `ServerState` (client, token cache, policy sets) |
| `client.py` | httpx client, issue #8 token cache, `_request` retry/error pipeline |
| `registry.py` | Tool decorator/guard, meta dispatch (`npm_discover`/`npm_call`), issue #4 policy |
| `tools.py` | The 52 typed handlers (`register_tools` factory) |
| `resources.py` | `skill://` MCP resources from `skills/*.md` |
| `http.py` | Issue #6 middleware: bearer gate, `/health`, body limit, transport security |
| `app.py` | `build_app()` — assembles one server build (state, MCPServer, tools, resources) |

Dependency rule: pure modules import nothing stateful; stateful modules take
the caller's `ServerState` explicitly; `server.py` wires one build per import
and re-exports the legacy module-level names (a module-class shim forwards the
legacy mutable globals onto the per-build state). Nothing imports `server.py`,
so there are no circular imports.

**Adding a tool:** write the handler in `npm_mcp/tools.py` inside
`register_tools` with the `@tool(description=...)` decorator (it applies the
issue #5 guard and issue #1 annotations), add its `TOOL_ANNOTATIONS` entry in
`npm_mcp/annotations.py` (import-time fail-fast if missing), use the shared
`validation.py` builders for payloads, and regenerate the golden snapshot with
`UPDATE_GOLDEN=1` if the contract intentionally changed.

## CI / release

`.github/workflows/build.yml` (self-hosted `homelab` runner, manual
`workflow_dispatch` or a pushed `20*.*.*` tag) runs a **test job first**: the
full pytest regression suite below, in the runtime-pinned dependency set, inside
`python:3.12-slim`. Only if it passes does the `build` job run
`scripts/build-release.sh`, which builds the image, smoke-tests it (health,
bearer rejection, MCP initialize + tools/list), pushes
`ghcr.io/fergnet-ca/npm-mcp-server:<tag>` and `:latest`, and cuts the GitHub
release. The image smoke checks remain a separate stage after the pytest gate.
Design note: one image with the transport chosen at runtime was picked over
separate stdio/http image variants; a variant-parameterized workflow is a
trivial change if ever needed.

## Tests

Deterministic regression suite (issue #3): no live NPM, no secrets — every
upstream call hits a fake NPM API (`tests/conftest.py::FakeNPM`) via
`httpx.MockTransport` in-process or a stdlib HTTP server for the subprocess
transport tests. Coverage: auth caching/refresh/concurrency, upstream errors
and timeouts, payload construction, partial updates and empty-update
rejection, input validation, recursive secret redaction (issue #2, typed and
meta modes), token expiry via fake-clock tests — exp-driven cache timing,
refresh margin, bounded-TTL fallback, one bounded retry and no repeat on
transport failures (issue #8), `NPM_API_TIMEOUT_SECONDS` validation reaching
the httpx client and the longer certificate-operation timeout, HTTP body
limits (Content-Length and chunked, structured 413) and Host/Origin
validation with absent-Origin acceptance (issue #6), read-only and
allow/deny policies, typed AND meta modes (isolated module loads),
`npm_discover`/`npm_call` (malformed args, denied/unknown tools, removed
`npm_get` contract, 52/52
parity), tool annotation catalogue drift checks (issue #1), multi-value
expand encoding and the per-endpoint relation matrix (issue #9), streamable
HTTP (health, missing/invalid bearer, initialize, session,
tools/list/call, resources/list/read) and stdio, plus a golden contract
snapshot (`tests/golden/contract.json`: tool count/names/descriptions/
input-schema fingerprints + resource URIs for both modes) that later
refactors diff against.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q          # 179 tests, ~80s
```

Regenerate the golden snapshot after an approved contract change (then commit
the diff): `UPDATE_GOLDEN=1 .venv/bin/python -m pytest tests/test_contract_golden.py`.
Test deps live in `requirements-dev.txt`; the runtime image installs only
`requirements.txt`.

## License

MIT