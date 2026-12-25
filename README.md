# Nginx Proxy Manager MCP Server

A Model Context Protocol (MCP) server for managing [Nginx Proxy Manager](https://nginxproxymanager.com/) through its REST API. Connect an MCP-compatible assistant or application to list, inspect and manage proxy hosts, redirection hosts, dead hosts, TCP/UDP streams, certificates, access lists, users and settings, and read audit logs.

- **52 typed tools** for NPM operations, with input validation and explicit MCP tool annotations.
- **Local stdio or Streamable HTTP** transports, using the same Python server and Docker image.
- **Optional on-demand tool discovery** (`npm_discover` + `npm_call`) for clients that benefit from a smaller tool catalog.
- **Read-only mode and allow/deny tool policies** (plain names or fnmatch globs) to restrict what clients may do.
- **Bundled MCP resources** with guidance for each NPM domain.

## Quick start

Choose a transport based on how your MCP client connects:

| Transport | How it works | Best for |
| --- | --- | --- |
| stdio | Client launches a process and communicates via stdin/stdout. No listening port. | Local clients, including clients running a local Docker CLI. |
| Streamable HTTP | Server runs as a persistent service at `/mcp`. | Remote clients or multiple clients connecting to a container. |

### 1. Configure NPM credentials

Create a local file called `npm-mcp.env` (or `.env` for Docker Compose):

```dotenv
NPM_API_BASE_URL=https://npm.example.com
NPM_API_EMAIL=admin@example.com
NPM_API_PASSWORD=replace-with-your-npm-password
NPM_API_VERIFY_SSL=true
```

Use the NPM management URL, without a trailing `/api`. The server must be able to reach this URL; it is not the URL your MCP clients connect to. The NPM account's permissions determine what the server can do. Prefer a dedicated account with only the permissions you need.

Keep credentials out of Git and protect the file (e.g. `chmod 600 npm-mcp.env` on Linux/macOS). Do not share it or paste credentials into examples. Docker environment variables are accessible to users with Docker administration privileges.

### 2. Run locally using Docker (stdio)

The MCP client starts the container itself. It does not connect to a pre-existing container or to a localhost TCP port.

For a client that supports the commonly used JSON stdio configuration format:

```json
{
  "mcpServers": {
    "nginx-proxy-manager": {
      "command": "docker",
      "args": [
        "run",
        "--rm",
        "-i",
        "--env-file",
        "/absolute/path/to/npm-mcp.env",
        "-e",
        "MCP_TRANSPORT=stdio",
        "ghcr.io/clsferguson/npm-mcp-server:latest"
      ]
    }
  }
}
```

The client needs access to a running Docker daemon and the Docker CLI. Use an absolute path to your env file. Docker pulls the image if it is not present locally; you can also pull it explicitly:

```bash
docker pull ghcr.io/clsferguson/npm-mcp-server:latest
```

The `-i` flag keeps stdin open; `--rm` removes the container when it exits. Do **not** add `-t` (TTY), `-d` (detach), or a published port. The client's JSON-RPC messages travel directly through the Docker process's standard input and output. The container's lifetime is tied to the MCP client connection.

**Networking:** localhost inside the container refers to the container itself, not the Docker host. If NPM runs on your host, Docker Desktop exposes `host.docker.internal`; on Linux, add `"--add-host=host.docker.internal:host-gateway"` to the Docker arguments before the image name and use the host's reachable NPM port in `NPM_API_BASE_URL`. The NPM listener must accept connections from the container. If NPM is another container, you can attach to its shared Docker network with `--network` and use its service DNS name and internal port. A normal reachable HTTPS NPM URL also works.

### 3. Or run a persistent Docker service (HTTP)

Generate a separate MCP access token:

```bash
openssl rand -hex 32
```

Create a `.env` file next to [`docker-compose.yml`](docker-compose.yml) containing the four NPM variables above, plus:

```dotenv
API_ACCESS_TOKEN=replace-with-your-generated-token
```

Start the service:

```bash
docker compose up -d
docker compose ps
```

The example publishes HTTP only on the Docker host's loopback interface by default. Configure your MCP client for **Streamable HTTP** with:

| Setting | Value |
| --- | --- |
| URL | `http://127.0.0.1:8080/mcp` |
| HTTP header | `Authorization: Bearer *** |

Client configuration formats differ; use your client's documented Streamable HTTP and custom-header settings. The token is distinct from the NPM API password.

For remote connections, use an HTTPS reverse proxy that forwards requests to the MCP service and preserves the Authorization header and MCP session headers. The container itself serves plain HTTP. A proxy on the same Docker network can reach the service by name without publishing a port; a proxy on the Docker host can use the loopback binding. Do not expose the unencrypted HTTP port to the internet. HTTP mode uses bearer-token authentication, not a built-in OAuth authorization server.

`GET /health` is unauthenticated for local/container health monitoring:

```bash
curl --fail http://127.0.0.1:8080/health
```

### Run from source without Docker

Requires Python 3.10+ and the dependencies in [`requirements.txt`](requirements.txt).

```bash
git clone https://github.com/clsferguson/npm-mcp-server.git
cd npm-mcp-server
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

Set the NPM variables in your MCP client's process environment (or launch it from an environment with those variables already set). Point your client at the Python interpreter in the virtual environment and the absolute path to the script:

```json
{
  "mcpServers": {
    "nginx-proxy-manager": {
      "command": "/absolute/path/to/npm-mcp-server/.venv/bin/python",
      "args": ["/absolute/path/to/npm-mcp-server/server.py"]
    }
  }
}
```

stdio is the default. Use `MCP_TRANSPORT=http` with the HTTP settings and token above to run a long-lived standalone service instead.

### Build your own Docker image

```bash
docker build -t npm-mcp-server .
```

Replace the registry image in either Docker example with `npm-mcp-server`. Versioned tags are available in [Releases](https://github.com/clsferguson/npm-mcp-server/releases) for deployments that need a pinned version.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NPM_API_BASE_URL` | — | NPM management base URL, without `/api`. |
| `NPM_API_EMAIL` | — | NPM account email. |
| `NPM_API_PASSWORD` | — | NPM account password. |
| `NPM_API_VERIFY_SSL` | `true` | Verify the upstream NPM TLS certificate; disable only when necessary on trusted networks. |
| `NPM_API_TIMEOUT_SECONDS` | `30` | Upstream HTTP client timeout in seconds. Validated positive integer, 1–3600; invalid values fail startup with a clear error. Certificate create/renew use an explicit longer floor (`max(configured, 120)`). |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. |
| `MCP_HOST` | `0.0.0.0` | HTTP listen address inside the server/container. |
| `MCP_PORT` | `8080` | HTTP listen port; MCP endpoint is `/mcp`. |
| `API_ACCESS_TOKEN` | — | Required only in HTTP mode; at least 32 characters. Bearer key for every `/mcp` request (constant-time comparison); unauthenticated requests get a structured `401` JSON error. |
| `MCP_HTTP_MAX_BODY_BYTES` | `4194304` (4 MiB) | HTTP request body size limit in bytes (validated 1–67108864). Enforced for Content-Length and chunked bodies before parsing; oversized requests get a structured `413` (`error_type: payload_too_large`). Invalid values fail startup. |
| `MCP_ALLOWED_HOSTS` | — | Comma-separated allowed `Host` header values (exact, or `host:*` wildcard-port). Setting this or `MCP_ALLOWED_ORIGINS` enables SDK DNS-rebinding protection; unset keeps it disabled for plain reverse-proxy deployments. |
| `MCP_ALLOWED_ORIGINS` | — | Comma-separated allowed `Origin` values (exact, or `origin:*` wildcard-port). Absent `Origin` (non-browser MCP clients) is accepted. Bad `Host` → `421`, bad `Origin` → `403`. |
| `MCP_TOOLS_ALLOW` | — | Comma-separated allowlist of tool names or fnmatch globs; all others are hidden. |
| `MCP_TOOLS_DENY` | — | Comma-separated denylist of tool names or fnmatch globs; matching tools are hidden. Deny wins over allow. |
| `MCP_TOOLS_POLICY_STRICT` | `true` | `false` downgrades malformed/unmatched policy patterns from a startup failure to a warning (compatibility option). |
| `NPM_READ_ONLY` | `false` | `true` hides write tools from `tools/list` and `npm_discover` and blocks them at dispatch with a structured error. |
| `MCP_META_TOOLS` | `false` | `true` exposes the two-tool discovery and dispatch mode instead of the typed catalog. See [Tool discovery](#tool-discovery). |

The server authenticates against NPM's token endpoint and caches its JWT. When the token carries an `exp` claim, cache expiry follows it (minus a 30-second refresh margin, so the token is renewed shortly *before* expiry); absent/invalid `exp` falls back to a bounded 10-minute TTL. Login is thread-safe, and a stale token triggers exactly one bounded re-login retry on `401`/`403` (ambiguous transport failures are never repeated).

## Tool policy

`MCP_TOOLS_ALLOW` / `MCP_TOOLS_DENY` select tools by **case-sensitive fnmatch
globs** — plain names keep working exactly as before, and `*` (also `?` and
`[seq]`) selects groups. The policy is evaluated against the canonical tool
catalogue at startup, *before* anything is advertised, and the same effective
policy applies in typed mode, `npm_discover` and `npm_call`. Deny always wins
over allow.

Filtering order (deterministic):

1. Startup validation of policy patterns.
2. `NPM_READ_ONLY=true` hides write tools — classification comes from the
   `readOnlyHint` entry in the tool annotation catalogue, snapshotted at
   import. Hidden writes are absent from `tools/list` and `npm_discover` and
   blocked at dispatch. The flag unset/`false` changes nothing.
3. `MCP_TOOLS_ALLOW` / `MCP_TOOLS_DENY` glob filtering.

A hidden tool is never discoverable or callable in any mode; `npm_call` on a
write that is both read-only-hidden and policy-denied reports `read_only`
(step 2 precedes step 3).

**Validation:** patterns that are malformed (unclosed `[` character class) or
match no catalogued tool fail startup with a clear error — a typo in a deny
rule can never fail open silently. `MCP_TOOLS_POLICY_STRICT=false` downgrades
problems to stderr warnings (the allow list still applies, so an unmatched
allow hides everything — never weakens a deny).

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

# Read-only deployment: writes hidden from discovery AND blocked at dispatch.
NPM_READ_ONLY=true python server.py
```

## Tool annotations

Every tool carries explicit MCP `ToolAnnotations` (`readOnlyHint`,
`destructiveHint`, `idempotentHint`, `openWorldHint`) from a single per-tool
catalogue. `tools/list` returns them in typed mode, and `npm_discover` returns
the same hints per catalogued tool in meta mode. Classification is audited
against the upstream NPM backend and a live 2.17.1 instance: reads are
non-destructive, updates/deletes are destructive, creates/renews are
non-idempotent, and `npm_call` is conservatively marked non-read-only.

Annotations drive the read-only policy, nothing else: `NPM_READ_ONLY=true`
hides/blocks exactly the tools whose catalogue entry says `readOnlyHint:
false`, and `MCP_TOOLS_ALLOW`/`MCP_TOOLS_DENY` filter by name/glob pattern
only — a client that ignores hints cannot bypass either policy.

## Tool discovery

By default, MCP clients receive the typed NPM tool catalog directly. For clients that load every tool schema into the model context, setting `MCP_META_TOOLS=true` exposes two tools instead:

- `npm_discover(query)` searches tool names and descriptions and returns the matching tools with their input schemas and annotation hints. An empty query returns the catalog. It is a pure local lookup and works with no NPM credentials configured.
- `npm_call(tool, args)` validates arguments against the selected tool's schema before dispatch, and returns the structured result unchanged. Unknown tool names return a structured error listing close matches; bad arguments return per-field validation errors.

The allow/deny policies also apply to the catalog in meta-tool mode. Excluded tools are hidden from discovery and rejected on execution with a structured `tool_not_allowed` error. `NPM_READ_ONLY=true` likewise hides write tools from discovery and blocks them in `npm_call` dispatch. Clients that already support deferred tool loading can generally use the default typed mode.

## Removed: the raw `npm_get` tool

The generic raw-API tool `npm_get(path)` was removed from the public catalog
(53 → 52 tools): it duplicated typed tools, bypassed per-tool policy
granularity, and encouraged raw paths over purpose-built tools. Neither mode
advertises or dispatches it anymore — `npm_call(tool="npm_get")` returns an
`unknown_tool` error with **no upstream request**, and no allow/deny/read-only
setting can re-enable it (the removal is structural). Migration:

| Was | Use instead |
| --- | --- |
| `npm_get("/settings")` | `npm_list_settings` |
| `npm_get("/users/me")` | `npm_get_user("me")` |
| `npm_get("/nginx/proxy-hosts")` | `npm_list_proxy_hosts` |
| `npm_get("/nginx/certificates/<id>")` | `npm_get_certificate(id)` |
| `npm_get("/audit-log")` | `npm_get_audit_log` |
| any other raw path | the typed tool for that domain |

## Response redaction

All upstream response data and error previews pass through a central recursive
redaction: values of known secret fields are replaced with `***` at any nesting
depth, while ids, names, domains, statuses and error messages are preserved as
diagnostics. Masked field families include `password`, `secret`, `token`,
`private_key`, `certificate_key`, `dns_provider_credentials`, `api_key`,
`passphrase` and `auth_secret` (exact names, case-insensitive, plus
`*_secret`/`*_token`/`*_password`/`*_credentials`/`*_key` suffixes). The
server's own login credentials and the bearer token never appear in tool
results, error envelopes or logs — in typed and meta mode alike.

## Agent guidance and API reference

The image and source include [domain-specific skills](skills/README.md) and the [API reference](docs/API-REFERENCE.md).

Skills are available through MCP resources. Use `resources/list` to enumerate them, read `skill://index` for the index, then open the relevant resource (such as `skill://proxy-hosts` or `skill://certificates`). Resources are Markdown. The `skills/` directory must be next to `server.py` for resource registration.

## Expand relations

List/get tools that support NPM relation expansion accept `expand` as a
single relation, a comma-separated string, or a list of relations; values are
validated against the per-endpoint matrix (duplicates are removed and the
result is encoded comma-separated for NPM). Unsupported relations are
rejected client-side — upstream answers them with a `500`. The per-domain
skill files document which relations each endpoint supports. Expanded
related objects ride along in the normal `data` envelope; secret-bearing
fields at any depth are masked by the redaction described above.

## Update semantics and compatibility

NPM update operations generally preserve unspecified fields. Certain collection fields replace the existing collection, such as proxy host `locations` and access-list `items`/`clients`. Access-list `satisfy_any` and `pass_auth` require `name` in the same request; `certificate_id: "new"` requests an inline Let's Encrypt certificate. Consult the relevant skill before modifying a host or access list.

Tested against Nginx Proxy Manager 2.17.1. The settings API is mounted at `/api/settings`, not under `/api/nginx`. Refer to the API reference for endpoint details.

## Architecture

The server is a Python package, `npm_mcp/`, with `server.py` kept as the
backwards-compatible entrypoint. Both stdio and HTTP modes, every environment
variable, tool name, schema, resource URI and result shape are pinned by the
golden contract suite (`tests/test_contract_golden.py`).

| Module | Responsibility |
| --- | --- |
| `config.py` | Constants and environment parsing (timeouts, body limits, tool-policy env readers) |
| `types.py` | Shared `Literal`/typing aliases used by tool signatures |
| `annotations.py` | Tool annotation catalogue + read-only write-tool snapshot |
| `redaction.py` | Recursive secret redaction chokepoints |
| `validation.py` | Pure payload builders/validators for every NPM domain |
| `state.py` | Per-build mutable `ServerState` (client, token cache, policy sets) |
| `client.py` | httpx client, token cache, request retry/error pipeline |
| `registry.py` | Tool decorator/guard, meta dispatch (`npm_discover`/`npm_call`), tool policy |
| `tools.py` | The 52 typed handlers (`register_tools` factory) |
| `resources.py` | `skill://` MCP resources from `skills/*.md` |
| `http.py` | HTTP middleware: bearer gate, `/health`, body limit, transport security |
| `app.py` | `build_app()` — assembles one server build (state, MCPServer, tools, resources) |

Dependency rule: pure modules import nothing stateful; stateful modules take
the caller's `ServerState` explicitly; `server.py` wires one build per import
and re-exports the legacy module-level names. Nothing imports `server.py`, so
there are no circular imports.

**Adding a tool:** write the handler in `npm_mcp/tools.py` inside
`register_tools` with the `@tool(description=...)` decorator (it applies the
read-only guard and annotations), add its catalogue entry in
`npm_mcp/annotations.py` (import-time fail-fast if missing), use the shared
`validation.py` builders for payloads, and regenerate the golden snapshot with
`UPDATE_GOLDEN=1` if the contract intentionally changed.

## Tests

Deterministic regression suite: no live NPM, no secrets — every upstream call
hits a fake NPM API (`tests/conftest.py::FakeNPM`) via `httpx.MockTransport`
in-process or a stdlib HTTP server for the subprocess transport tests.
Coverage: auth caching/refresh/concurrency, upstream errors and timeouts,
payload construction, partial updates and empty-update rejection, input
validation, recursive secret redaction (typed and meta modes), token expiry
via fake-clock tests, HTTP body limits and Host/Origin validation, read-only
and allow/deny policies in both modes, `npm_discover`/`npm_call` (malformed
args, denied/unknown tools, removed `npm_get` contract, 52/52 parity),
annotation catalogue drift checks, multi-value expand encoding, streamable
HTTP and stdio end-to-end, and a golden contract snapshot
(`tests/golden/contract.json`) that later refactors diff against.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

Regenerate the golden snapshot after an approved contract change (then commit
the diff): `UPDATE_GOLDEN=1 .venv/bin/python -m pytest tests/test_contract_golden.py`.
Test dependencies live in `requirements-dev.txt`; the runtime image installs
only `requirements.txt`.

## CI / release

`.github/workflows/build.yml` (manual `workflow_dispatch` or a pushed
`20*.*.*` tag) runs a **test job first**: the full pytest regression suite
above, in the runtime-pinned dependency set, inside `python:3.12-slim`. Only
if it passes does the build job run `scripts/build-release.sh`, which builds
the image, smoke-tests it (health, bearer rejection, MCP initialize +
tools/list), pushes `ghcr.io/clsferguson/npm-mcp-server:<tag>` and `:latest`,
and cuts the GitHub release. One image serves both transports — the transport
is chosen at runtime via `MCP_TRANSPORT`.

## License

MIT