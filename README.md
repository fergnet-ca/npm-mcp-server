# npm-mcp-server

Nginx Proxy Manager (NPM) control as an MCP server. Exposes NPM's REST API as
53 strictly-typed read/write tools (proxy hosts, redirection hosts, dead hosts,
TCP/UDP streams, certificates, access lists, users, global settings, audit log,
raw API access) so an MCP client can manage the proxy without raw curl.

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
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. |
| `MCP_HOST` | `0.0.0.0` | HTTP-mode listen address. |
| `MCP_PORT` | `8080` | HTTP-mode listen port. MCP endpoint is served at `/mcp`. |
| `API_ACCESS_TOKEN` | — | **Required in HTTP mode**, minimum 32 characters. Bearer key for all `/mcp` requests. |
| `MCP_TOOLS_ALLOW` | — | Comma-separated allowlist of tool names; all others are hidden. |
| `MCP_TOOLS_DENY` | — | Comma-separated denylist of tool names; listed tools are hidden. |
| `NPM_READ_ONLY` | `false` | `true` blocks write tools (`npm_create_*`, `npm_update_*`, `npm_delete_*`, `npm_enable_*`, `npm_disable_*`, `npm_renew_*`) with a structured error. |
| `MCP_META_TOOLS` | `false` | `true` exposes a collapsed two-tool surface (`npm_discover` + `npm_call`) instead of the 53 typed tools. See [Meta-tool mode](#meta-tool-mode). |

The server authenticates against NPM's `/api/tokens` and caches the JWT for
10 minutes, retrying once on expiry.

### Generating the bearer key

```bash
openssl rand -hex 32
```

HTTP mode refuses to start when `API_ACCESS_TOKEN` is missing or shorter than
32 characters. Unauthenticated requests get a structured `401` JSON error
(`error_type: unauthorized`), never a crash. `GET /health` is unauthenticated
and intended for container healthchecks.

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
to the container's `/mcp` path. DNS-rebinding protection is disabled in the
SDK layer because the public `Host` header belongs to the proxy; the bearer
token is the actual gate. Point MCP clients at `https://<proxy-host>/mcp`.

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

Set `MCP_META_TOOLS=true` to replace the 53 typed tools with two meta-tools:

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
context (Claude Desktop and similar). 53 schemas are a large fixed token cost;
two meta-tool schemas plus on-demand discovery are not. Clients with their own
deferral/loading mechanisms (e.g. Hermes Agent) don't need this mode — the
typed surface is cheaper for them to use directly.

`MCP_TOOLS_ALLOW` / `MCP_TOOLS_DENY` apply to the full catalog in meta mode:
policy-excluded tools are hidden from `npm_discover` results and rejected by
`npm_call` with a structured `tool_not_allowed` error. An allow list of
catalogued tool names keeps the two meta-tools registered (they are only
excluded when named explicitly in `MCP_TOOLS_DENY`).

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

- **read** (`npm_list_*`, `npm_get_*`, status checks, `npm_test_http_challenge`,
  `npm_get`): `readOnlyHint: true`, `idempotentHint: true`, `openWorldHint: true`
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

**Annotations are hints, not authorization.** They advise clients about what a
tool *may* do; they never gate anything. Enforcement stays where it was:
`NPM_READ_ONLY` blocks write tools by name prefix, and
`MCP_TOOLS_ALLOW`/`MCP_TOOLS_DENY` filter the registered catalogue — a client
that ignores hints cannot bypass either policy, and a mis-set hint cannot
weaken it. Regression tests assert the hints cannot drift from the actual
policy classification.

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
related objects ride along in the normal `data` envelope; access-list item
passwords stay masked upstream (see the redaction notes in the issue #2 work).

## Compatibility notes

Verified against a live NPM 2.17.1 instance: streams, users, DNS providers,
proxy/redirection/dead hosts, access lists, certificates, global settings
(including `trust_forwarded_proto`) and reports all work. One upstream
quirk worth knowing: NPM mounts the settings API at the top level
(`/api/settings`), not under `/nginx` — the settings tools target that
path.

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
rejection, input validation, secret-redaction baseline, read-only and
allow/deny policies, typed AND meta modes (isolated module loads),
`npm_discover`/`npm_call` (malformed args, denied/unknown tools, 53/53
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
.venv/bin/python -m pytest -q          # 119 tests, ~50s
```

Regenerate the golden snapshot after an approved contract change (then commit
the diff): `UPDATE_GOLDEN=1 .venv/bin/python -m pytest tests/test_contract_golden.py`.
Test deps live in `requirements-dev.txt`; the runtime image installs only
`requirements.txt`.

## License

MIT