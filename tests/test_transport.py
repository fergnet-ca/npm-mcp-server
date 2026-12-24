"""Real transport tests (issue #3): streamable HTTP and stdio, each in a fresh
process, talking to the fake NPM over real TCP. Covers health, missing/invalid
bearer, initialize, session handling, tools/list, tools/call, resources/list,
resources/read, and meta-mode surface in a fresh process."""
from __future__ import annotations

import json
import time

import pytest

from conftest import (
    FAKE_BEARER,
    FAKE_EMAIL,
    FAKE_PASSWORD,
    HttpMcpClient,
    StdioRPC,
    free_port,
    golden_tool_count,
    mcp_tools_list,
    spawn_server,
)

TYPED_PARITY_TOOLS = ("npm_list_proxy_hosts", "npm_list_streams", "npm_create_user", "npm_list_settings")


@pytest.fixture
def base_env(npm_server):
    """Synthetic env for a spawned server pointed at the fake NPM."""
    return {
        "NPM_API_BASE_URL": f"http://127.0.0.1:{npm_server.server_address[1]}",
        "NPM_API_EMAIL": FAKE_EMAIL,
        "NPM_API_PASSWORD": FAKE_PASSWORD,
        "API_ACCESS_TOKEN": FAKE_BEARER,
        "MCP_META_TOOLS": "",
        "NPM_READ_ONLY": "",
        "MCP_TOOLS_ALLOW": "",
        "MCP_TOOLS_DENY": "",
    }


# --- streamable HTTP ------------------------------------------------------------
def test_http_health_open_and_bearer_gate(base_env):
    port = free_port()
    proc = spawn_server({**base_env, "MCP_TRANSPORT": "http", "MCP_PORT": str(port)})
    try:
        base = f"http://127.0.0.1:{port}"
        # health is open, no auth
        ready = False
        for _ in range(50):
            try:
                import httpx

                with httpx.Client(timeout=2) as client:
                    resp = client.get(base + "/health")
                if resp.status_code == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.2)
        assert ready, "server never became healthy"
        health = resp.json()
        assert health["status"] == "ok"
        assert health["transport"] == "http"

        # missing bearer -> structured 401
        anon = HttpMcpClient(base, token=None)
        status, body = anon.call("initialize", {"protocolVersion": "2025-06-18"})
        assert status == 401
        assert body["error_type"] == "unauthorized"
        assert "Bearer" in body["message"]
        anon.close()

        # invalid bearer -> structured 401
        bad = HttpMcpClient(base, token="***")
        status, body = bad.call("initialize", {"protocolVersion": "2025-06-18"})
        assert status == 401
        assert body["error_type"] == "unauthorized"
        bad.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_http_initialize_session_tools_resources(base_env, fake_npm):
    port = free_port()
    proc = spawn_server({**base_env, "MCP_TRANSPORT": "http", "MCP_PORT": str(port)})
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                import httpx

                with httpx.Client(timeout=2) as client:
                    if client.get(base + "/health").status_code == 200:
                        break
            except Exception:
                pass
            time.sleep(0.2)

        client = HttpMcpClient(base)
        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "pytest-http", "version": "0"},
            },
        }
        status, body, _ = client.post(init)
        assert status == 200, body
        assert client.session, "initialize did not return an Mcp-Session-Id"
        assert body["result"]["serverInfo"]["name"] == "nginx-proxy-manager"

        client.post({"jsonrpc": "2.0", "method": "notifications/initialized"})

        status, listing = client.call("tools/list", {}, req_id=2)
        assert status == 200
        names = {tool["name"] for tool in listing["result"]["tools"]}
        assert len(names) == golden_tool_count()
        assert set(TYPED_PARITY_TOOLS) <= names

        status, called = client.call(
            "tools/call", {"name": "npm_list_users", "arguments": {}}, req_id=3
        )
        assert status == 200, called
        text = called["result"]["content"][0]["text"]
        payload = json.loads(text)
        assert payload["ok"] is True
        assert isinstance(payload["data"], list)
        # The write/read really went to the fake NPM on the correct route.
        assert any(
            r["path"] == "/api/users" and r["method"] == "GET" for r in fake_npm.requests
        )

        status, resources = client.call("resources/list", {}, req_id=4)
        assert status == 200
        uris = {res["uri"] for res in resources["result"]["resources"]}
        assert "skill://index" in uris
        assert len(uris) == 8

        status, read = client.call(
            "resources/read", {"uri": "skill://index"}, req_id=5
        )
        assert status == 200
        content = read["result"]["contents"][0]["text"]
        assert "skill" in content.lower()
        client.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_http_requires_long_token_at_startup(base_env):
    port = free_port()
    proc = spawn_server(
        {**base_env, "MCP_TRANSPORT": "http", "MCP_PORT": str(port), "API_ACCESS_TOKEN": "***"}
    )
    rc = proc.wait(timeout=15)
    assert rc != 0
    stderr = proc.stderr.read().decode(errors="replace")
    assert "32" in stderr


def test_http_unknown_transport_rejected(base_env):
    port = free_port()
    proc = spawn_server({**base_env, "MCP_TRANSPORT": "carrier-pigeon"})
    rc = proc.wait(timeout=15)
    assert rc != 0
    assert "Unknown MCP_TRANSPORT" in proc.stderr.read().decode(errors="replace")


# --- stdio ------------------------------------------------------------------------
def test_stdio_typed_surface_and_calls(base_env, fake_npm):
    proc = spawn_server({**base_env, "MCP_TRANSPORT": "stdio"})
    rpc = StdioRPC(proc)
    try:
        tools = mcp_tools_list(rpc)
        names = {tool["name"] for tool in tools}
        assert len(names) == golden_tool_count()
        assert set(TYPED_PARITY_TOOLS) <= names

        called = rpc.call(
            "tools/call", {"name": "npm_config_status", "arguments": {}}
        )
        payload = json.loads(called["result"]["content"][0]["text"])
        assert payload["ok"] is True
        assert payload["base_url"].startswith("http://127.0.0.1:")
        assert any(r["path"] == "/api/tokens" for r in fake_npm.requests)

        resources = rpc.call("resources/list", {})
        uris = {res["uri"] for res in resources["result"]["resources"]}
        assert len(uris) == 8
        read = rpc.call("resources/read", {"uri": "skill://streams"})
        assert "stream" in read["result"]["contents"][0]["text"].lower()
    finally:
        rpc.close()


def test_stdio_meta_mode_fresh_process(base_env, fake_npm):
    proc = spawn_server({**base_env, "MCP_TRANSPORT": "stdio", "MCP_META_TOOLS": "true"})
    rpc = StdioRPC(proc)
    try:
        tools = mcp_tools_list(rpc)
        assert {tool["name"] for tool in tools} == {"npm_discover", "npm_call"}

        discover = rpc.call(
            "tools/call", {"name": "npm_discover", "arguments": {"query": "stream"}}
        )
        payload = json.loads(discover["result"]["content"][0]["text"])
        assert payload["ok"] is True
        # Superset: "upstream" in descriptions also contains "stream".
        assert payload["count"] >= 7
        found = {t["name"] for t in payload["tools"]}
        assert "npm_list_streams" in found

        called = rpc.call(
            "tools/call",
            {"name": "npm_call", "arguments": {"tool": "npm_list_users", "args": {}}},
        )
        payload = json.loads(called["result"]["content"][0]["text"])
        assert payload["ok"] is True
        assert any(r["path"] == "/api/users" for r in fake_npm.requests)

        unknown = rpc.call(
            "tools/call",
            {"name": "npm_call", "arguments": {"tool": "npm_nope", "args": {}}},
        )
        payload = json.loads(unknown["result"]["content"][0]["text"])
        assert payload["error_type"] == "unknown_tool"
    finally:
        rpc.close()


def test_stdio_read_only_blocks_writes(base_env, fake_npm):
    """Issue #5: typed read-only mode HIDES write tools from tools/list; naming
    a hidden write directly is blocked at the SDK level (unknown tool) and
    never executed. Structured read_only dispatch errors stay covered for meta
    mode (npm_call) in test_annotations/test_policy_globs."""
    proc = spawn_server({**base_env, "MCP_TRANSPORT": "stdio", "NPM_READ_ONLY": "true"})
    rpc = StdioRPC(proc)
    try:
        names = {tool["name"] for tool in mcp_tools_list(rpc)}
        assert "npm_delete_stream" not in names  # write: hidden from discovery
        assert "npm_list_streams" in names  # read: still advertised
        called = rpc.call(
            "tools/call",
            {"name": "npm_delete_stream", "arguments": {"id": 7}},
        )
        text = called["result"]["content"][0]["text"]
        assert "npm_delete_stream" in text  # unknown-tool block, not executed
        assert not any(r["method"] == "DELETE" for r in fake_npm.requests)
    finally:
        rpc.close()


def test_stdio_deny_policy_hides_tools(base_env, fake_npm):
    proc = spawn_server(
        {**base_env, "MCP_TRANSPORT": "stdio", "MCP_TOOLS_DENY": "npm_delete_proxy_host,npm_disable_stream"}
    )
    rpc = StdioRPC(proc)
    try:
        tools = mcp_tools_list(rpc)
        names = {tool["name"] for tool in tools}
        assert "npm_delete_proxy_host" not in names
        assert "npm_disable_stream" not in names
        assert len(names) == golden_tool_count() - 2
    finally:
        rpc.close()