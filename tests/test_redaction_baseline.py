"""Central recursive secret redaction (issue #2).

Upstream secret-bearing fields are masked with ``***`` at any nesting depth in
BOTH typed and meta modes, while non-sensitive diagnostics (ids, names, auth
types, error messages) are preserved. The server's own login credentials and
bearer token never appear in results, logs or error previews.
"""
from __future__ import annotations

import json

import httpx
import pytest

from conftest import FAKE_PASSWORD, load_server


@pytest.fixture
def client(fake_npm):
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    yield server
    server._close_client()


def test_user_auth_secret_redacted_diagnostics_preserved(client, fake_npm):
    result = client.npm_get_user("me")
    assert result["ok"] is True
    auth = result["data"]["auth"]
    assert auth["secret"] == "***"  # masked
    assert auth["type"] == "password"  # non-sensitive diagnostic preserved
    assert result["data"]["name"] == "Test Admin"  # rest of the record intact


def test_access_list_item_passwords_redacted(client, fake_npm):
    result = client.npm_get_access_list(id=3)
    assert result["ok"] is True
    items = result["data"]["items"]
    assert items[0]["password"] == "***"
    assert items[0]["username"] == "alice"  # preserved
    assert result["data"]["name"] == "fake-acl"


def test_nested_and_array_redaction_recursive(client, fake_npm):
    deep = {
        "id": 1,
        "meta": {"dns_provider_credentials": "sensitive", "dns_provider": "cloudflare"},
        "items": [{"password": "***"}, {"nested": {"secret": "x", "keep": 1}}],
    }
    fake_npm.overrides[("GET", "/api/nginx/certificates/9")] = (200, deep, "application/json")
    result = client.npm_get_certificate(id=9)
    assert result["ok"] is True
    data = result["data"]
    assert data["meta"]["dns_provider_credentials"] == "***"
    assert data["meta"]["dns_provider"] == "cloudflare"
    assert data["items"][0]["password"] == "***"
    assert data["items"][1]["nested"] == {"secret": "***", "keep": 1}
    assert data["id"] == 1


def test_error_preview_redacted(client, fake_npm):
    fake_npm.overrides[("GET", "/api/nginx/proxy-hosts")] = (
        500,
        {"error": "boom", "debug": {"password": "leaked-in-error", "token": "t"}},
    )
    result = client.npm_list_proxy_hosts()
    assert result["ok"] is False
    preview = json.loads(result["response_preview"])
    assert preview["debug"]["password"] == "***"
    assert preview["debug"]["token"] == "***"
    assert preview["error"] == "boom"  # diagnostics preserved


def test_redaction_applies_in_meta_mode(fake_npm):
    """Issue #2 audit: meta mode dispatches through the same _request path."""
    server = load_server(MCP_META_TOOLS="true")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    tool = server.mcp._tool_manager._tools["npm_call"]
    import asyncio

    res = asyncio.run(tool.fn(tool="npm_get_user", args={"user_id": "me"}))
    assert res["ok"] is True
    assert res["data"]["auth"]["secret"] == "***"
    server._close_client()


def test_server_credentials_never_leak_into_results(client, fake_npm):
    for call in (
        lambda: client.npm_list_users(),
        lambda: client.npm_get_user("me"),
        lambda: client.npm_get_proxy_host(id=5),
        lambda: client.npm_list_settings(),
        lambda: client.npm_config_status(),
    ):
        result = call()
        dumped = json.dumps(result, default=str)
        assert FAKE_PASSWORD not in dumped, "login password leaked into tool result"
        token = client._TOKEN
        assert token and token not in dumped, "bearer token leaked into tool result"


def test_error_envelopes_do_not_leak_credentials(client, fake_npm):
    fake_npm.overrides[("GET", "/api/nginx/proxy-hosts")] = (500, {"error": "boom"})
    result = client.npm_list_proxy_hosts()
    dumped = json.dumps(result, default=str)
    assert FAKE_PASSWORD not in dumped
    assert client._TOKEN not in dumped


def test_redaction_helper_units():
    server = load_server()
    assert server._is_secret_key("PASSWORD")
    assert server._is_secret_key("db_password")
    assert server._is_secret_key("auth_secret")
    assert server._is_secret_key("private_key")
    assert not server._is_secret_key("key_type")
    assert not server._is_secret_key("pass_auth")
    assert not server._is_secret_key("domain_names")
    assert server._redact([{"token": "***"}, {"a": [{"secret": "***"}]}]) == [
        {"token": "***"},
        {"a": [{"secret": "***"}]},
    ]