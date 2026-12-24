"""Issues #4 + #5: wildcard allow/deny policy and read-only discovery hiding.

Issue #4: glob patterns (fnmatch, case-sensitive), deny precedence, startup
validation of malformed/unmatched patterns (strict by default, explicit
compat option), policy evaluated against the canonical catalogue before
advertising, meta-tool denial semantics, npm_call bypass attempts.
Issue #5: read/write classification centralized on TOOL_ANNOTATIONS
(readOnlyHint), writes hidden from tools/list AND npm_discover, dispatch
blocking kept, read-only filtering applied BEFORE allow/deny, default
behavior unchanged when the flag is unset.

Every expectation is data-driven from the golden contract (tool names) and
the TOOL_ANNOTATIONS catalogue, so the npm_get removal (t_0f454251) only
needs a golden regen — no hardcoded counts.
"""
from __future__ import annotations

import subprocess

import httpx
import pytest

from conftest import (
    StdioRPC,
    boot,
    call_registered,
    golden,
    golden_tool_names,
    load_server,
    mcp_tools_list,
    spawn_server,
)

CREATE_USER_ARGS = {"name": "n", "nickname": "k", "email": "e@x.com"}


def _writes(server) -> set[str]:
    """Golden tool names classified as writes per the catalogue (issue #5)."""
    return {
        name for name in golden_tool_names() if not server.TOOL_ANNOTATIONS[name]["readOnlyHint"]
    }


def _group(server, prefix: str) -> set[str]:
    return {name for name in golden_tool_names() if name.startswith(prefix)}


# --- issue #4: glob patterns in typed mode -----------------------------------
def test_deny_glob_hides_group_typed(fake_npm):
    server = load_server(MCP_TOOLS_DENY="npm_delete_*")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == golden_tool_names() - _group(server, "npm_delete_")
    server._close_client()


def test_allow_glob_keeps_group_typed(fake_npm):
    server = load_server(MCP_TOOLS_ALLOW="npm_list_*")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == _group(server, "npm_list_")
    server._close_client()


def test_single_wildcard_allow_keeps_full_surface(fake_npm):
    server = load_server(MCP_TOOLS_ALLOW="*")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == golden_tool_names()
    server._close_client()


def test_overlapping_allow_deny_deny_wins(fake_npm):
    server = load_server(MCP_TOOLS_ALLOW="npm_*", MCP_TOOLS_DENY="npm_delete_*")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == golden_tool_names() - _group(server, "npm_delete_")
    server._close_client()


def test_patterns_are_case_sensitive(fake_npm):
    # Uppercase pattern matches nothing: compat mode warns, nothing is hidden.
    server = load_server(MCP_TOOLS_DENY="NPM_DELETE_*", MCP_TOOLS_POLICY_STRICT="false")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == golden_tool_names()
    server._close_client()
    # Exact-case lowercase hides the group.
    server2 = load_server(MCP_TOOLS_DENY="npm_delete_*")
    server2._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server2)
    assert set(server2.mcp._tool_manager._tools) == golden_tool_names() - _group(server2, "npm_delete_")
    server2._close_client()


def test_policy_excludes_glob_unit(fake_npm):
    server = load_server()
    boot(server)
    excludes = server._policy_excludes
    assert excludes("npm_delete_proxy_host", None, {"npm_delete_*"}) is True
    assert excludes("npm_create_proxy_host", None, {"npm_delete_*"}) is False
    # deny wins over allow, by glob or exact
    assert excludes("npm_delete_proxy_host", {"npm_*"}, {"npm_delete_*"}) is True
    assert excludes("npm_delete_proxy_host", {"npm_delete_*"}, {"npm_delete_proxy_host"}) is True
    # allow glob membership
    assert excludes("npm_delete_proxy_host", {"npm_delete_*"}, None) is False
    assert excludes("npm_get_proxy_host", {"npm_delete_*"}, None) is True
    # meta names stay exempt under an allow list (B1 semantics unchanged)
    assert excludes("npm_discover", {"npm_list_users"}, None) is False
    server._close_client()


@pytest.mark.parametrize("allow,deny", [("", ""), (" , ", ""), ("", "  ")])
def test_empty_policy_values_do_not_filter(fake_npm, allow, deny):
    server = load_server(MCP_TOOLS_ALLOW=allow, MCP_TOOLS_DENY=deny)
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == golden_tool_names()
    server._close_client()


# --- issue #4: startup validation ---------------------------------------------
def test_unmatched_pattern_fails_startup_by_default(fake_npm):
    server = load_server(MCP_TOOLS_DENY="npm_delet_proxy_host")  # typo
    with pytest.raises(SystemExit) as excinfo:
        boot(server)
    message = str(excinfo.value)
    assert "npm_delet_proxy_host" in message
    assert "MCP_TOOLS_POLICY_STRICT" in message


def test_malformed_pattern_fails_startup(fake_npm):
    server = load_server(MCP_TOOLS_ALLOW="npm_[create_*")  # unclosed character class
    with pytest.raises(SystemExit) as excinfo:
        boot(server)
    assert "malformed" in str(excinfo.value)


def test_compat_mode_downgrades_problems_to_warnings(fake_npm, capsys):
    server = load_server(MCP_TOOLS_ALLOW="npm_[create_*", MCP_TOOLS_POLICY_STRICT="false")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)  # must not raise
    assert "malformed" in capsys.readouterr().err
    # The allow list stays in force (matching nothing hides everything — the
    # safe direction; compat mode only downgrades the failure, never weakens).
    assert set(server.mcp._tool_manager._tools) == set()
    server._close_client()


# --- issue #4: meta mode -------------------------------------------------------
def test_allow_glob_meta_mode_keeps_meta_tools(fake_npm):
    server = load_server(MCP_META_TOOLS="true", MCP_TOOLS_ALLOW="npm_list_*")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == {"npm_discover", "npm_call"}
    listed = call_registered(server, "npm_discover", query="")
    assert {tool["name"] for tool in listed["tools"]} == _group(server, "npm_list_")
    res = call_registered(server, "npm_call", tool="npm_create_user", args=CREATE_USER_ARGS)
    assert res["error_type"] == "tool_not_allowed"
    assert not fake_npm.requests
    server._close_client()


def test_meta_tools_denied_by_glob_leave_empty_surface(fake_npm):
    """Deny semantics extend to the meta-tools themselves: denying both leaves
    an intentionally empty advertised surface (documented behavior)."""
    server = load_server(MCP_META_TOOLS="true", MCP_TOOLS_DENY="npm_*")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert set(server.mcp._tool_manager._tools) == set()
    assert {"npm_discover", "npm_call"} <= server._POLICY_EXCLUDED
    server._close_client()


def test_glob_denied_tool_never_discoverable_or_callable(fake_npm):
    server = load_server(MCP_META_TOOLS="true", MCP_TOOLS_DENY="npm_create_*")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    listed = call_registered(server, "npm_discover", query="create")
    assert not [tool for tool in listed["tools"] if tool["name"].startswith("npm_create_")]
    res = call_registered(server, "npm_call", tool="npm_create_user", args=CREATE_USER_ARGS)
    assert res["error_type"] == "tool_not_allowed"
    assert res["tool"] == "npm_create_user"
    assert not fake_npm.requests
    server._close_client()


# --- issue #5: centralized classification --------------------------------------
def test_write_classification_snapshot_matches_catalogue(fake_npm):
    server = load_server()
    boot(server)
    assert server._WRITE_TOOLS == frozenset(_writes(server))
    # The meta-tools are dispatch surfaces, not writes.
    assert "npm_call" not in server._WRITE_TOOLS
    assert "npm_discover" not in server._WRITE_TOOLS
    server._close_client()


def test_read_only_hides_writes_from_typed_list(fake_npm):
    server = load_server(NPM_READ_ONLY="true")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    registered = set(server.mcp._tool_manager._tools)
    assert registered == golden_tool_names() - _writes(server)
    assert server._READ_ONLY_HIDDEN == frozenset(_writes(server))
    # Reads still work.
    assert call_registered(server, "npm_list_users")["ok"] is True
    server._close_client()


def test_read_only_guard_blocks_direct_write_calls(fake_npm):
    """Defense in depth: with _READ_ONLY set after boot the write tools stay
    registered (no hiding pass), and the dispatch guard still blocks them."""
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    server._READ_ONLY = True
    res = call_registered(server, "npm_delete_stream", id=7)
    assert res["error_type"] == "read_only"
    assert res["tool"] == "npm_delete_stream"
    assert not fake_npm.requests
    server._close_client()


def test_read_only_omits_writes_from_discover(fake_npm):
    server = load_server(MCP_META_TOOLS="true", NPM_READ_ONLY="true")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    listed = call_registered(server, "npm_discover", query="")
    assert {tool["name"] for tool in listed["tools"]} == golden_tool_names() - _writes(server)
    # Defense in depth: dispatch still blocks writes with a structured error.
    res = call_registered(server, "npm_call", tool="npm_delete_stream", args={"id": 7})
    assert res["error_type"] == "read_only"
    assert not fake_npm.requests
    # Reads dispatch normally.
    assert call_registered(server, "npm_call", tool="npm_list_users", args={})["ok"] is True
    server._close_client()


def test_read_only_filtering_precedes_allow_deny(fake_npm):
    # Read-only hidden AND policy-denied: the tool reports read_only (filter
    # order), and only the read-only set records it.
    server = load_server(
        MCP_META_TOOLS="true", NPM_READ_ONLY="true", MCP_TOOLS_DENY="npm_delete_proxy_host"
    )
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    assert "npm_delete_proxy_host" in server._READ_ONLY_HIDDEN
    assert "npm_delete_proxy_host" not in server._POLICY_EXCLUDED
    res = call_registered(server, "npm_call", tool="npm_delete_proxy_host", args={"id": 5})
    assert res["error_type"] == "read_only"
    assert not fake_npm.requests
    server._close_client()
    # An allow list cannot re-enable a read-only-hidden write.
    server2 = load_server(
        MCP_META_TOOLS="true", NPM_READ_ONLY="true", MCP_TOOLS_ALLOW="npm_create_user"
    )
    server2._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server2)
    listed = call_registered(server2, "npm_discover", query="create_user")
    assert not [tool for tool in listed["tools"] if tool["name"] == "npm_create_user"]
    res2 = call_registered(server2, "npm_call", tool="npm_create_user", args=CREATE_USER_ARGS)
    assert res2["error_type"] == "read_only"
    assert not fake_npm.requests
    server2._close_client()


def test_default_mode_unchanged_when_flag_unset(fake_npm):
    server = load_server()
    boot(server)
    assert server._READ_ONLY is False
    assert not server._READ_ONLY_HIDDEN
    assert not server._POLICY_EXCLUDED
    assert set(server.mcp._tool_manager._tools) == golden_tool_names()
    server._close_client()


def test_read_only_leaves_resources_intact(fake_npm):
    """Issue #5: read-only tools and resource guidance are preserved."""
    server = load_server(NPM_READ_ONLY="true")
    boot(server)
    resources = server.mcp._resource_manager._resources
    assert len(resources) == golden()["typed"]["resource_count"] == 8
    server._close_client()


def test_raw_get_policy_interaction(fake_npm):
    """Issue #5 acceptance: raw GET policy interaction. npm_get is classified
    read, so read-only hiding never touches it; allow/deny still governs it.
    Once t_0f454251 removes it, naming it in policy cannot re-enable it."""
    if "npm_get" in golden_tool_names():
        server = load_server(NPM_READ_ONLY="true")
        server._CLIENT = httpx.Client(transport=fake_npm.transport())
        boot(server)
        assert "npm_get" in server.mcp._tool_manager._tools  # read: survives hiding
        assert call_registered(server, "npm_get", path="/users")["ok"] is True
        server._close_client()
        denied = load_server(MCP_TOOLS_DENY="npm_get")
        denied._CLIENT = httpx.Client(transport=fake_npm.transport())
        boot(denied)
        assert "npm_get" not in denied.mcp._tool_manager._tools  # policy still hides it
        denied._close_client()
    else:
        server = load_server(
            MCP_META_TOOLS="true", MCP_TOOLS_ALLOW="npm_get", MCP_TOOLS_POLICY_STRICT="false"
        )
        server._CLIENT = httpx.Client(transport=fake_npm.transport())
        boot(server)
        res = call_registered(server, "npm_call", tool="npm_get", args={"path": "/users"})
        assert res["error_type"] == "unknown_tool"  # removal beats allow-listing
        assert not fake_npm.requests
        server._close_client()


# --- subprocess end-to-end ------------------------------------------------------
def test_stdio_read_only_tools_list_hides_writes():
    proc = spawn_server({"NPM_READ_ONLY": "true"})
    rpc = StdioRPC(proc)
    try:
        tools = mcp_tools_list(rpc)
    finally:
        rpc.close()
    reference = load_server()
    try:
        names = {tool["name"] for tool in tools}
        assert names == golden_tool_names() - _writes(reference)
    finally:
        reference._close_client()


def test_stdio_strict_policy_typo_exits_with_clear_error():
    proc = spawn_server({"MCP_TOOLS_DENY": "npm_delet_*"})
    try:
        _, err = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        pytest.fail("server did not exit on an invalid policy")
    assert proc.returncode != 0
    assert b"npm_delet_*" in err
    assert b"MCP_TOOLS_POLICY_STRICT" in err