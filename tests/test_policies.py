"""Read-only mode and MCP_TOOLS_ALLOW/DENY policies, typed AND meta mode
(issue #3 acceptance; B1 regression: meta-mode policy enforcement)."""
from __future__ import annotations

import httpx
import pytest

from conftest import boot, call_registered, golden_tool_count, golden_tool_names, load_server


@pytest.fixture
def typed_client(fake_npm):
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    yield server
    server._close_client()


@pytest.fixture
def meta_client(fake_npm):
    server = load_server(MCP_META_TOOLS="true")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    yield server
    server._close_client()


# --- read-only enforcement ----------------------------------------------------
def test_read_only_blocks_writes_allows_reads(typed_client):
    typed_client._READ_ONLY = True
    blocked = typed_client.npm_create_proxy_host(
        domain_names=["a.example"], forward_scheme="http", forward_host="10.0.0.1", forward_port=80
    )
    assert blocked["ok"] is False
    assert blocked["error_type"] == "read_only"
    assert blocked["tool"] == "npm_create_proxy_host"
    assert "NPM_READ_ONLY" in blocked["message"]

    allowed = typed_client.npm_list_users()
    assert allowed["ok"] is True


def test_read_only_covers_every_write_prefix(typed_client, fake_npm):
    typed_client._READ_ONLY = True
    # One representative per write prefix; each is blocked before any HTTP call.
    for call in (
        lambda: typed_client.npm_create_user(name="n", nickname="k", email="e@x.com"),
        lambda: typed_client.npm_update_stream(id=7, forwarding_port=1),
        lambda: typed_client.npm_delete_proxy_host(id=5),
        lambda: typed_client.npm_enable_stream(id=7),
        lambda: typed_client.npm_disable_dead_host(id=6),
        lambda: typed_client.npm_renew_certificate(id=9),
        lambda: typed_client.npm_update_setting(value="404"),
    ):
        res = call()
        assert res["error_type"] == "read_only", res
    assert not any(r["method"] in ("POST", "PUT", "DELETE") for r in fake_npm.requests)


def test_read_only_via_env_flag(fake_npm):
    server = load_server(NPM_READ_ONLY="true")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert server._READ_ONLY is True
    res = server.npm_update_stream(id=7, forwarding_port=1)
    assert res["error_type"] == "read_only"
    server._close_client()


def test_read_only_blocks_writes_in_meta_mode(meta_client):
    meta_client._READ_ONLY = True
    res = call_registered(
        meta_client, "npm_call", tool="npm_create_user",
        args={"name": "n", "nickname": "k", "email": "e@x.com"},
    )
    assert res["error_type"] == "read_only"
    reads = call_registered(meta_client, "npm_call", tool="npm_list_users", args={})
    assert reads["ok"] is True


# --- allow/deny in typed mode --------------------------------------------------
def test_deny_removes_tools_from_registry(typed_client, fake_npm):
    server = load_server(MCP_TOOLS_DENY="npm_delete_proxy_host,npm_disable_stream")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    registered = server.mcp._tool_manager._tools
    assert "npm_delete_proxy_host" not in registered
    assert "npm_disable_stream" not in registered
    assert len(registered) == golden_tool_count() - 2
    server._close_client()


def test_allow_keeps_only_listed_tools(typed_client, fake_npm):
    server = load_server(MCP_TOOLS_ALLOW="npm_list_users,npm_get_proxy_host")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    registered = server.mcp._tool_manager._tools
    assert set(registered) == {"npm_list_users", "npm_get_proxy_host"}
    server._close_client()


def test_policy_excludes_unit(typed_client):
    excludes = typed_client._policy_excludes
    assert excludes("npm_get", {"npm_get"}, None) is False
    assert excludes("npm_other", {"npm_get"}, None) is True
    assert excludes("npm_get", None, {"npm_get"}) is True
    # deny wins over allow
    assert excludes("npm_get", {"npm_get"}, {"npm_get"}) is True
    # meta names survive an allow list of catalogued names (B1)
    assert excludes("npm_discover", {"npm_list_users"}, None) is False
    assert excludes("npm_discover", None, {"npm_discover"}) is True


# --- allow/deny in meta mode (B1 regression) ------------------------------------
def test_meta_deny_hides_from_discover_and_blocks_call(meta_client, fake_npm):
    server = load_server(MCP_META_TOOLS="true", MCP_TOOLS_DENY="npm_create_user")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert "npm_create_user" in server._POLICY_EXCLUDED
    discovered = call_registered(server, "npm_discover", query="npm_create_user")
    assert all(t["name"] != "npm_create_user" for t in discovered["tools"])
    res = call_registered(
        server, "npm_call", tool="npm_create_user",
        args={"name": "n", "nickname": "k", "email": "e@x.com"},
    )
    assert res["error_type"] == "tool_not_allowed"
    assert res["tool"] == "npm_create_user"
    server._close_client()


def test_meta_allow_list_keeps_meta_tools_registered(meta_client, fake_npm):
    server = load_server(MCP_META_TOOLS="true", MCP_TOOLS_ALLOW="npm_list_users")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    registered = server.mcp._tool_manager._tools
    assert set(registered) == {"npm_discover", "npm_call"}  # meta names exempt from allow
    assert "npm_create_user" in server._POLICY_EXCLUDED  # everything else excluded
    res = call_registered(
        server, "npm_call", tool="npm_create_user",
        args={"name": "n", "nickname": "k", "email": "e@x.com"},
    )
    assert res["error_type"] == "tool_not_allowed"
    # An allowed catalogued tool dispatches normally.
    allowed = call_registered(server, "npm_call", tool="npm_list_users", args={})
    assert allowed["ok"] is True
    server._close_client()


def test_unknown_policy_names_warn_in_compat_mode(meta_client, fake_npm, capsys):
    """Issue #4: unmatched patterns fail startup by default; the explicit
    compatibility option (MCP_TOOLS_POLICY_STRICT=false) downgrades them to
    warnings and keeps serving the full surface."""
    server = load_server(
        MCP_META_TOOLS="true", MCP_TOOLS_DENY="npm_not_a_tool", MCP_TOOLS_POLICY_STRICT="false"
    )
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    captured = capsys.readouterr()
    assert "npm_not_a_tool" in captured.err
    assert len(server.mcp._tool_manager._tools) == 2
    server._close_client()


def test_removed_tool_cannot_be_reenabled_by_policy(fake_npm):
    """A removed tool (npm_get, t_0f454251) must stay uncallable even when an
    ALLOW list names it and regardless of read-only mode — removal is
    structural, not policy-driven. Strict once the removal lands. Compat mode
    is pinned because after removal the named pattern is unmatched (issue #4
    validation would otherwise fail startup)."""
    if "npm_get" not in golden_tool_names():
        server = load_server(
            MCP_META_TOOLS="true", MCP_TOOLS_ALLOW="npm_get", MCP_TOOLS_POLICY_STRICT="false"
        )
        server._CLIENT = httpx.Client(transport=fake_npm.transport())
        boot(server)
        res = call_registered(server, "npm_call", tool="npm_get", args={"path": "/users"})
        assert res["error_type"] == "unknown_tool"  # unknown beats allow-listing
        assert not fake_npm.requests
        server._READ_ONLY = True
        res2 = call_registered(server, "npm_call", tool="npm_get", args={"path": "/users"})
        assert res2["error_type"] == "unknown_tool"  # read-only never masks removal
        assert not fake_npm.requests
        server._close_client()
    else:
        pytest.skip("npm_get still catalogued; t_0f454251 removes it (issue #2 revision)")
