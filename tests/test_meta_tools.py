"""Meta-tool mode: npm_discover / npm_call behaviour and typed<->meta parity
(issue #3: "test discover, call, malformed args, denied/unknown tools and parity")."""
from __future__ import annotations

import httpx
import pytest

from conftest import boot, call_registered, golden_tool_count, golden_tool_names, load_server


@pytest.fixture
def meta(fake_npm):
    server = load_server(MCP_META_TOOLS="true")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    yield server
    server._close_client()


@pytest.fixture
def typed(fake_npm):
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    yield server
    server._close_client()


# --- registration surface ------------------------------------------------------
def test_meta_mode_registers_exactly_two_tools(meta):
    assert set(meta.mcp._tool_manager._tools) == {"npm_discover", "npm_call"}
    assert len(meta._TOOL_REGISTRY) == golden_tool_count()


def test_parity_typed_and_meta_registries(meta, typed):
    typed_names = set(typed.mcp._tool_manager._tools)
    meta_names = set(meta._TOOL_REGISTRY)
    assert typed_names == meta_names
    assert len(typed_names) == golden_tool_count()


def test_discover_works_without_credentials(fake_npm):
    server = load_server(MCP_META_TOOLS="true")
    # No _CLIENT injected: any NPM call would fail loudly.
    boot(server)
    result = call_registered(server, "npm_discover", query="")
    assert result["ok"] is True
    assert result["count"] == golden_tool_count()
    assert result["needs_configuration"] is False
    assert not fake_npm.requests
    server._close_client()


# --- npm_discover ---------------------------------------------------------------
def test_discover_filters_by_keyword(meta):
    result = call_registered(meta, "npm_discover", query="stream")
    names = {t["name"] for t in result["tools"]}
    stream_tools = {
        "npm_list_streams", "npm_get_stream", "npm_create_stream",
        "npm_update_stream", "npm_delete_stream", "npm_enable_stream",
        "npm_disable_stream",
    }
    # All stream tools match; note "upstream" in descriptions also contains
    # "stream", so the result is a superset (substring search, current behaviour).
    assert stream_tools <= names
    assert "npm_list_users" not in names
    for tool in result["tools"]:
        assert "input_schema" in tool and tool["input_schema"]["type"] == "object"


def test_discover_empty_query_lists_all_with_schemas(meta):
    result = call_registered(meta, "npm_discover", query="")
    assert result["count"] == golden_tool_count()
    assert all(t["input_schema"] for t in result["tools"])


def test_discover_no_matches(meta):
    result = call_registered(meta, "npm_discover", query="zzz-no-such-thing")
    assert result["ok"] is True
    assert result["count"] == 0


# --- npm_call -------------------------------------------------------------------
def test_call_unknown_tool_returns_close_matches(meta):
    res = call_registered(meta, "npm_call", tool="npm_lst_streams")
    assert res["error_type"] == "unknown_tool"
    assert "npm_list_streams" in res["close_matches"]
    assert res["known_tool_count"] == golden_tool_count()


def test_call_malformed_args_not_a_dict(meta):
    res = call_registered(meta, "npm_call", tool="npm_list_users", args="not-a-dict")
    assert res["error_type"] == "validation_error"
    assert "JSON object" in res["message"]


def test_call_missing_required_args(meta):
    res = call_registered(meta, "npm_call", tool="npm_create_stream", args={})
    assert res["error_type"] == "validation_error"
    assert res["tool"] == "npm_create_stream"
    fields = {issue["field"] for issue in res["issues"]}
    assert {"incoming_port", "forwarding_host", "forwarding_port"} <= fields


def test_call_wrong_arg_types(meta):
    res = call_registered(meta, "npm_call", tool="npm_get_proxy_host", args={"id": "abc"})
    assert res["error_type"] == "validation_error"
    assert any(issue["field"] == "id" for issue in res["issues"])


def test_call_valid_dispatch_hits_fake(meta, fake_npm):
    res = call_registered(meta, "npm_call", tool="npm_list_streams", args={})
    assert res["ok"] is True
    assert res["path"] == "/nginx/streams"
    assert fake_npm.requests[-1]["path"] == "/api/nginx/streams"


def test_call_preserves_read_only_and_validation_policies(meta):
    meta._READ_ONLY = True
    res = call_registered(meta, "npm_call", tool="npm_delete_stream", args={"id": 7})
    assert res["error_type"] == "read_only"
    meta._READ_ONLY = False
    res = call_registered(meta, "npm_call", tool="npm_get_stream", args={"id": 0})
    assert res["error_type"] == "validation_error"

def test_npm_get_removal_contract(meta, fake_npm):
    """Issue #2 revision (t_0f454251): npm_get is REMOVED (53->52 tools).

    While present, this test skips; once the removal lands and the golden is
    regenerated, it becomes strict: npm_call("npm_get") must return
    unknown_tool with NO upstream request.
    """
    if "npm_get" in golden_tool_names():
        pytest.skip("npm_get still catalogued; t_0f454251 removes it (issue #2 revision)")
    res = call_registered(meta, "npm_call", tool="npm_get", args={"path": "/users"})
    assert res["error_type"] == "unknown_tool"
    assert res["close_matches"]  # suggests close catalogued names
    assert not fake_npm.requests
