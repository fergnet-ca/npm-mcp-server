# Nginx Proxy Manager MCP Server

A Model Context Protocol (MCP) server for managing [Nginx Proxy Manager](https://nginxproxymanager.com/) through its REST API. Connect an MCP-compatible assistant or application to list, inspect and manage proxy hosts, redirection hosts, dead hosts, TCP/UDP streams, certificates, access lists, users and settings, and read audit logs.

- **Typed tools** for NPM operations, with input validation.
- **Local stdio or Streamable HTTP** transports, using the same Python server and Docker image.
- **Optional on-demand tool discovery** for clients that benefit from a smaller tool catalog.
- **Read-only mode and tool allow/deny lists** to restrict what clients may do.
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
        "ghcr.io/fergnet-ca/npm-mcp-server:latest"
      ]
    }
  }
}
```

The client needs access to a running Docker daemon and the Docker CLI. Use an absolute path to your env file. Docker pulls the image if it is not present locally; you can also pull it explicitly:

```bash
docker pull ghcr.io/fergnet-ca/npm-mcp-server:latest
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
| HTTP header | `Authorization: Bearer YOUR_TOKEN` |

Client configuration formats differ; use your client's documented Streamable HTTP and custom-header settings. The token is distinct from the NPM API password.

For remote connections, use an HTTPS reverse proxy that forwards requests to the MCP service and preserves the Authorization header and MCP session headers. The container itself serves plain HTTP. A proxy on the same Docker network can reach the service by name without publishing a port; a proxy on the Docker host can use the loopback binding. Do not expose the unencrypted HTTP port to the internet. HTTP mode uses bearer-token authentication, not a built-in OAuth authorization server.

`GET /health` is unauthenticated for local/container health monitoring:

```bash
curl --fail http://127.0.0.1:8080/health
```

### Run from source without Docker

Requires Python 3.10+ and the dependencies in [`requirements.txt`](requirements.txt).

```bash
git clone https://github.com/fergnet-ca/npm-mcp-server.git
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

stdio is the default. Use `MCP_TRANSPORT=http` with the HTTP settings and token below to run a long-lived standalone service instead.

### Build your own Docker image

```bash
docker build -t npm-mcp-server .
```

Replace the registry image in either Docker example with `npm-mcp-server`. Versioned tags are available in [Releases](https://github.com/fergnet-ca/npm-mcp-server/releases) for deployments that need a pinned version.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `NPM_API_BASE_URL` | — | NPM management base URL, without `/api`. |
| `NPM_API_EMAIL` | — | NPM account email. |
| `NPM_API_PASSWORD` | — | NPM account password. |
| `NPM_API_VERIFY_SSL` | `true` | Verify the upstream NPM TLS certificate; disable only when necessary on trusted networks. |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. |
| `MCP_HOST` | `0.0.0.0` | HTTP listen address inside the server/container. |
| `MCP_PORT` | `8080` | HTTP listen port; MCP endpoint is `/mcp`. |
| `API_ACCESS_TOKEN` | — | Required only in HTTP mode; at least 32 characters. |
| `MCP_TOOLS_ALLOW` | — | Comma-separated allowlist of tool names. |
| `MCP_TOOLS_DENY` | — | Comma-separated denylist of tool names. |
| `NPM_READ_ONLY` | `false` | Block write operations. |
| `MCP_META_TOOLS` | `false` | Use the two-tool discovery and dispatch mode. |

The server authenticates against NPM's token endpoint and caches its JWT. HTTP mode requires a valid access token at startup and rejects unauthenticated MCP requests; the health endpoint does not require authentication.

## Tool discovery

By default, MCP clients receive the typed NPM tool catalog directly. For clients that load every tool schema into the model context, setting `MCP_META_TOOLS=true` exposes two tools instead:

- `npm_discover(query)` searches the available tools and returns their input schemas. An empty query returns the catalog.
- `npm_call(tool, args)` validates arguments against the selected tool's schema, executes it, and returns the structured result.

The allow/deny policies also apply to the catalog in meta-tool mode. Excluded tools are hidden from discovery and rejected on execution. Clients that already support deferred tool loading can generally use the default typed mode.

## Agent guidance and API reference

The image and source include [domain-specific skills](skills/README.md) and the [API reference](docs/API-REFERENCE.md).

Skills are available through MCP resources. Use `resources/list` to enumerate them, read `skill://index` for the index, then open the relevant resource (such as `skill://proxy-hosts` or `skill://certificates`). Resources are Markdown. The `skills/` directory must be next to `server.py` for resource registration.

## Update semantics and compatibility

NPM update operations generally preserve unspecified fields. Certain collection fields replace the existing collection, such as proxy host `locations` and access-list `items`/`clients`. Access-list `satisfy_any` and `pass_auth` require `name` in the same request; `certificate_id: "new"` requests an inline Let's Encrypt certificate. Consult the relevant skill before modifying a host or access list.

Tested against Nginx Proxy Manager 2.17.1. The settings API is mounted at `/api/settings`, not under `/api/nginx`. Refer to the API reference for endpoint details.

## Releases

The release workflow builds and smoke-tests the container, publishes a versioned image and the `latest` tag to GitHub Container Registry, and creates the corresponding GitHub release.

## License

MIT
