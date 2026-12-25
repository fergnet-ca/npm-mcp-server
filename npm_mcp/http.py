"""Issue #7 split: streamable-HTTP transport hardening (issue #6).

``BearerAuthAndHealthMiddleware`` gives the open ``GET /health`` and the
bearer gate; ``max_body_bytes``/``too_large_payload``/``structured_413_send``
enforce MCP_HTTP_MAX_BODY_BYTES with a structured 413; ``transport_security``
maps MCP_ALLOWED_HOSTS/ORIGINS onto the SDK DNS-rebinding protection.
"""
from __future__ import annotations

import json
import os
import secrets
import sys
from typing import Any, Callable

try:  # mcp >= 2.0
    from mcp.server.transport_security import TransportSecuritySettings
except ImportError:  # mcp 1.x (stdio only)
    TransportSecuritySettings = None  # type: ignore[assignment]

from npm_mcp import config
from npm_mcp.config import (
    APP_NAME,
    APP_VERSION,
    DEFAULT_MAX_BODY_BYTES,
    MAX_BODY_BYTES_LIMIT,
)

async def send_json(send: Callable[[dict[str, Any]], Any], status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def max_body_bytes() -> int:
    """Issue #6: MCP_HTTP_MAX_BODY_BYTES — validated positive bounded value."""
    raw = (os.getenv("MCP_HTTP_MAX_BODY_BYTES") or "").strip()
    if not raw:
        return DEFAULT_MAX_BODY_BYTES
    try:
        value = int(raw)
    except ValueError:
        sys.exit(
            f"[{APP_NAME} mcp] MCP_HTTP_MAX_BODY_BYTES must be a positive integer "
            f"number of bytes (got '{raw}')."
        )
    if not 0 < value <= MAX_BODY_BYTES_LIMIT:
        sys.exit(
            f"[{APP_NAME} mcp] MCP_HTTP_MAX_BODY_BYTES must be between 1 and "
            f"{MAX_BODY_BYTES_LIMIT} bytes (got {value})."
        )
    return value


def too_large_payload(limit: int) -> dict[str, Any]:
    return {
        "ok": False,
        "error_type": "payload_too_large",
        "message": (
            f"Request body exceeds the {limit}-byte limit "
            "(MCP_HTTP_MAX_BODY_BYTES). Send a smaller JSON-RPC message."
        ),
        "max_bytes": limit,
    }


class BearerAuthAndHealthMiddleware:
    """ASGI middleware: open GET /health, bearer-token gate for everything
    else, and the issue #6 bounded request body (structured 413 before the
    SDK parses anything; the SDK's own limit middleware is the chunked-body
    backstop and its plain 413 is rewritten to the structured payload here).
    """

    def __init__(self, app: Any, token: str, max_body_bytes: int) -> None:
        self.app = app
        self.token = token
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path == "/health":
            await send_json(
                send,
                200,
                {"status": "ok", "service": APP_NAME, "version": APP_VERSION, "transport": "http"},
            )
            return
        headers = dict(scope.get("headers") or [])
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        scheme, _, rest = authorization.partition(" ")
        authorized = scheme.strip().lower() == "bearer" and secrets.compare_digest(rest.strip(), self.token)
        if not authorized:
            await send_json(
                send,
                401,
                {
                    "ok": False,
                    "error_type": "unauthorized",
                    "message": "Missing or invalid bearer token. Send 'Authorization: Bearer <API_ACCESS_TOKEN>' (minimum 32 characters; generate with: openssl rand -hex 32).",
                },
            )
            return
        # Issue #6: declared Content-Length over the limit is rejected here,
        # before any buffering (the SDK middleware catches chunked overflow).
        declared = headers.get(b"content-length", b"").decode("latin-1").strip()
        if declared:
            try:
                if int(declared) > self.max_body_bytes:
                    await send_json(send, 413, too_large_payload(self.max_body_bytes))
                    return
            except ValueError:
                pass
        await self.app(scope, receive, structured_413_send(send, self.max_body_bytes))


def structured_413_send(send: Any, limit: int) -> Any:
    """Rewrite the SDK middleware's plain-text 413 into the structured payload."""
    state = {"replacing": False, "sent": False}

    async def wrapped(message: dict[str, Any]) -> None:
        if message.get("type") == "http.response.start":
            if message.get("status") == 413:
                state["replacing"] = True
                body = json.dumps(too_large_payload(limit)).encode()
                await send(
                    {
                        "type": "http.response.start",
                        "status": 413,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                            (b"cache-control", b"no-store"),
                        ],
                    }
                )
                return
            await send(message)
            return
        if message.get("type") == "http.response.body":
            if state["replacing"]:
                if not state["sent"]:
                    state["sent"] = True
                    await send({"type": "http.response.body", "body": json.dumps(too_large_payload(limit)).encode()})
                return
            await send(message)
            return
        await send(message)

    return wrapped


def transport_security() -> tuple[Any, bool]:
    """Issue #6: explicit allowed Hosts/Origins via SDK transport security.

    Returns (settings, configured). When MCP_ALLOWED_HOSTS/MCP_ALLOWED_ORIGINS
    are set, DNS-rebinding protection is ENABLED with those values (exact
    match, or a ``:*`` wildcard-port pattern); otherwise protection stays
    disabled for plain reverse-proxy deployments (documented). Absent Origin
    headers are accepted by the SDK for non-browser MCP clients.
    """
    hosts = sorted(config.csv_env("MCP_ALLOWED_HOSTS") or [])
    origins = sorted(config.csv_env("MCP_ALLOWED_ORIGINS") or [])
    configured = bool(hosts or origins)
    if TransportSecuritySettings is None:
        return None, configured
    return (
        TransportSecuritySettings(
            enable_dns_rebinding_protection=configured,
            allowed_hosts=hosts,
            allowed_origins=origins,
        ),
        configured,
    )


def run_http(mcp, host: str, port: int, token: str) -> None:
    import uvicorn

    limit = max_body_bytes()
    security, configured = transport_security()
    kwargs: dict[str, Any] = {
        "streamable_http_path": "/mcp",
        "host": host,
        "max_request_body_size": limit,
    }
    if security is not None:
        kwargs["transport_security"] = security
    app = mcp.streamable_http_app(**kwargs)
    wrapped = BearerAuthAndHealthMiddleware(app, token, limit)
    print(
        f"[{APP_NAME} mcp] streamable HTTP on http://{host}:{port}/mcp "
        f"(bearer auth; GET /health open; body limit {limit} bytes; "
        f"host/origin validation {'ENABLED' if configured else 'disabled'})",
        file=sys.stderr,
    )
    uvicorn.run(wrapped, host=host, port=port, log_level="info")
