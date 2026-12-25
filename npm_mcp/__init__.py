"""npm_mcp — the Nginx Proxy Manager MCP server implementation (issue #7).

The package split (server.py remains the backwards-compatible entrypoint):

- ``config``      constants + environment parsing (timeouts, body limits)
- ``types``       shared Literal/ParamSpec typing aliases
- ``annotations`` issue #1 TOOL_ANNOTATIONS catalogue + issue #5 write snapshot
- ``redaction``   issue #2 recursive secret redaction chokepoints
- ``validation``  pure payload builders/validators for every NPM domain
- ``state``       per-build mutable ServerState (client, token cache, policy)
- ``client``      httpx client, issue #8 token cache, _request pipeline
- ``registry``    tool decorator/guard, meta dispatch, issue #4 tool policy
- ``tools``       the 52 typed handlers (register_tools factory)
- ``resources``   skill:// MCP resources
- ``http``        issue #6 HTTP middleware, body limit, transport security
- ``app``         build_app: assemble one server build
"""