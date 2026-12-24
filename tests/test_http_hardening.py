"""HTTP hardening (issue #6): bounded request bodies and Host/Origin validation.

Spawned-server tests against the fake NPM over real TCP: oversized bodies
(Content-Length AND chunked) get a structured 413 before parsing; configured
allowed Hosts/Origins enable SDK DNS-rebinding protection (bad Host -> 421,
bad Origin -> 403, absent Origin accepted for non-browser MCP clients);
unconfigured deployments keep working (rebinding protection off) and no new
unauthenticated public path appears.
"""
from __future__ import annotations

import json
import time

import httpx
import pytest

from conftest import FAKE_BEARER, FAKE_EMAIL, FAKE_PASSWORD, HttpMcpClient, free_port, spawn_server


@pytest.fixture
def base_env(npm_server):
    return {
        "NPM_API_BASE_URL": f"http://127.0.0.1:{npm_server.server_address[1]}",
        "NPM_API_EMAIL": FAKE_EMAIL,
        "NPM_API_PASSWORD": FAKE_PASSWORD,
        "API_ACCESS_TOKEN": FAKE_BEARER,
        "MCP_TRANSPORT": "http",
        "MCP_HOST": "127.0.0.1",
        "MCP_META_TOOLS": "",
        "NPM_READ_ONLY": "",
        "MCP_TOOLS_ALLOW": "",
        "MCP_TOOLS_DENY": "",
    }


def wait_healthy(port: str) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=2) as client:
                if client.get(port + "/health").status_code == 200:
                    return
        except Exception:
            pass
        time.sleep(0.2)
    raise AssertionError("server never became healthy")


def init_payload() -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest-http-hardening", "version": "0"},
        },
    }


# --- bounded body size -----------------------------------------------------------
def test_oversized_content_length_gets_structured_413(base_env):
    port = str(free_port())
    proc = spawn_server({**base_env, "MCP_PORT": port, "MCP_HTTP_MAX_BODY_BYTES": "128"})
    try:
        base = f"http://127.0.0.1:{port}"
        wait_healthy(base)
        big = {**init_payload(), "params": {**init_payload()["params"], "padding": "x" * 4096}}
        with httpx.Client(timeout=5) as client:
            resp = client.post(
                base + "/mcp",
                content=json.dumps(big),
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": f"Bearer {FAKE_BEARER}",
                },
            )
        assert resp.status_code == 413
        body = resp.json()
        assert body["error_type"] == "payload_too_large"
        assert body["max_bytes"] == 128
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_oversized_chunked_body_gets_structured_413(base_env):
    port = str(free_port())
    proc = spawn_server({**base_env, "MCP_PORT": port, "MCP_HTTP_MAX_BODY_BYTES": "128"})
    try:
        base = f"http://127.0.0.1:{port}"
        wait_healthy(base)
        chunk = json.dumps(init_payload())  # ~250 bytes in small pieces
        pieces = [chunk[i : i + 16] for i in range(0, len(chunk), 16)]
        with httpx.Client(timeout=5) as client:
            resp = client.post(
                base + "/mcp",
                content=(piece.encode() for piece in pieces),  # generator -> chunked
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": f"Bearer {FAKE_BEARER}",
                },
            )
        assert resp.status_code == 413
        body = resp.json()
        assert body["error_type"] == "payload_too_large"
        assert body["max_bytes"] == 128
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_body_under_limit_processes_normally(base_env):
    port = str(free_port())
    proc = spawn_server({**base_env, "MCP_PORT": port, "MCP_HTTP_MAX_BODY_BYTES": "4096"})
    try:
        base = f"http://127.0.0.1:{port}"
        wait_healthy(base)
        client = HttpMcpClient(base)
        status, body, _ = client.post(init_payload())
        assert status == 200, body
        assert client.session
        client.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_default_body_limit_is_documented_4mib():
    from conftest import load_server

    server = load_server()
    assert server.DEFAULT_MAX_BODY_BYTES == 4 * 1024 * 1024
    assert server._max_body_bytes() == 4 * 1024 * 1024  # unset env -> default
    server._close_client()


@pytest.mark.parametrize("value", ["abc", "0", "-1"])
def test_invalid_body_size_config_fails_clearly(base_env, value):
    port = str(free_port())
    proc = spawn_server({**base_env, "MCP_PORT": port, "MCP_HTTP_MAX_BODY_BYTES": value})
    rc = proc.wait(timeout=15)
    assert rc != 0
    stderr = proc.stderr.read().decode(errors="replace")
    assert "MCP_HTTP_MAX_BODY_BYTES" in stderr


# --- Host/Origin validation --------------------------------------------------------
def test_allowed_hosts_enables_rebinding_protection(base_env):
    port = str(free_port())
    proc = spawn_server({**base_env, "MCP_PORT": port, "MCP_ALLOWED_HOSTS": "127.0.0.1:*"})
    try:
        base = f"http://127.0.0.1:{port}"
        wait_healthy(base)
        # Legit LAN request: Host matches the wildcard-port pattern.
        client = HttpMcpClient(base)
        status, body, _ = client.post(init_payload())
        assert status == 200, body
        client.close()
        # Spoofed Host header -> 421 (SDK DNS-rebinding protection).
        with httpx.Client(timeout=5) as http:
            resp = http.post(
                base + "/mcp",
                content=json.dumps(init_payload()),
                headers={
                    "Host": "evil.example",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": f"Bearer {FAKE_BEARER}",
                },
            )
        assert resp.status_code == 421
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_allowed_origins_and_absent_origin(base_env):
    port = str(free_port())
    proc = spawn_server(
        {
            **base_env,
            "MCP_PORT": port,
            "MCP_ALLOWED_HOSTS": "127.0.0.1:*",
            "MCP_ALLOWED_ORIGINS": "https://app.example.com",
        }
    )
    try:
        base = f"http://127.0.0.1:{port}"
        wait_healthy(base)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {FAKE_BEARER}",
        }
        with httpx.Client(timeout=5) as http:
            # Absent Origin: non-browser MCP clients are accepted.
            resp = http.post(base + "/mcp", content=json.dumps(init_payload()), headers=headers)
            assert resp.status_code == 200, resp.text
            # Matching Origin accepted.
            resp = http.post(
                base + "/mcp",
                content=json.dumps(init_payload()),
                headers={**headers, "Origin": "https://app.example.com"},
            )
            assert resp.status_code == 200, resp.text
            # Bad Origin rejected with 403.
            resp = http.post(
                base + "/mcp",
                content=json.dumps(init_payload()),
                headers={**headers, "Origin": "https://evil.example"},
            )
            assert resp.status_code == 403
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_unconfigured_host_origin_stays_open_and_health_independent(base_env):
    """Backwards compatibility: no env vars -> rebinding protection disabled."""
    port = str(free_port())
    proc = spawn_server({**base_env, "MCP_PORT": port})
    try:
        base = f"http://127.0.0.1:{port}"
        wait_healthy(base)
        with httpx.Client(timeout=5) as http:
            # Arbitrary Host header accepted (protection off), /health open.
            resp = http.post(
                base + "/mcp",
                content=json.dumps(init_payload()),
                headers={
                    "Host": "whatever.example",
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": f"Bearer {FAKE_BEARER}",
                },
            )
            assert resp.status_code == 200, resp.text
            health = http.get(base + "/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"
            # No new unauthenticated public path: /mcp still bearer-gated.
            anon = http.post(
                base + "/mcp",
                content=json.dumps(init_payload()),
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            assert anon.status_code == 401
            assert anon.json()["error_type"] == "unauthorized"
    finally:
        proc.terminate()
        proc.wait(timeout=10)