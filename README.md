# npm-mcp-server

Nginx Proxy Manager (NPM) control as an MCP stdio server. Exposes NPM's REST
API as 35 strictly-typed read/write tools (proxy hosts, redirection hosts,
dead hosts, client certificates, TLS options, users, audit log, raw API
access) so an MCP client can manage the proxy without raw curl.

Credentials are read from an env file at runtime (default
`~/.hermes/.env`); nothing is hardcoded.

## Env vars

| Var | Meaning |
|-----|---------|
| `NPM_API_BASE_URL` | NPM base URL, e.g. `https://npm.example.com` |
| `NPM_API_EMAIL` | NPM admin email |
| `NPM_API_PASSWORD` | NPM admin password |

The server authenticates against `/api/tokens` and caches the token for
10 minutes.

## Install

```bash
pip install -r requirements.txt
```

Requires Python 3.10+ and the `mcp` SDK. The server script also imports
`httpx` and `python-dotenv` (covered by requirements.txt).

## Known issue: mcp SDK 2.0

`server.py` was written against **mcp SDK 1.x** and imports
`from mcp.server.fastmcp import FastMCP`, which was **removed in mcp 2.0**
(replaced by `MCPServer` in `mcp.server.mcpserver`). On a 2.0 install it
fails with:

```
ModuleNotFoundError: No module named 'mcp.server.fastmcp'
```

Two fixes, pick one:
- pin `mcp<2` (requirements.txt currently allows both; pin if you're on 1.x), or
- apply the 2.0 migration: swap the import to
  `from mcp.server.mcpserver import MCPServer` (constructor kwargs
  `name`/`instructions` and the `@server.tool()` / `server.run()` surface are
  compatible; a working migrated reference for the 2.0 API is
  `clsferguson/reddit-mcp`).

## Run (stdio)

```bash
python server.py
```

## Example: Hermes Agent

`~/.hermes/config.yaml`:

```yaml
mcp_servers:
  nginx-proxy-manager:
    command: /path/to/venv/bin/python
    args:
      - /abs/path/to/npm-mcp-server/server.py
```

## Example: Claude Desktop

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

## License

MIT
