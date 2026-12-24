"""Issue #1: MCP tool annotations catalogue.

Asserts the catalogue is complete, well-formed, honest (matches the actual
read/write policy classification), never substitutes for enforcement, and is
surfaced identically in typed tools/list and npm_discover output.
"""
from __future__ import annotations

import httpx
import pytest

from conftest import (
    StdioRPC,
    boot,
    call_registered,
    golden_tool_names,
    load_server,
    mcp_tools_list,
    spawn_server,
)

HINT_KEYS = {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}


@pytest.fixture
def typed(fake_npm):
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    yield server
    server._close_client()


@pytest.fixture
def meta(fake_npm):
    server = load_server(MCP_META_TOOLS="true")
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    boot(server)
    yield server
    server._close_client()


# --- catalogue completeness and shape ---------------------------------------
def test_catalogue_covers_exactly_the_tool_surface(typed, meta):
    expected = golden_tool_names() | {"npm_discover", "npm_call"}
    assert set(typed.TOOL_ANNOTATIONS) == expected
    # Meta mode catalogues the same typed tools; the two meta names are the
    # registered surface there.
    assert set(meta.TOOL_ANNOTATIONS) == expected
    assert set(meta._TOOL_REGISTRY) | set(meta._META_TOOL_NAMES) == expected


def test_catalogue_entries_are_well_formed(typed):
    for name, hints in typed.TOOL_ANNOTATIONS.items():
        assert set(hints) == HINT_KEYS, name
        assert all(isinstance(value, bool) for value in hints.values()), name


def test_every_registered_tool_carries_its_catalogue_annotations(typed):
    for name, tool in typed.mcp._tool_manager._tools.items():
        annotations = tool.annotations
        assert annotations is not None, name
        dumped = annotations.model_dump(by_alias=True, exclude_none=True)
        assert dumped == {k: v for k, v in typed.TOOL_ANNOTATIONS[name].items()}, name


# --- honest classification (drift vs actual policy) --------------------------
def test_read_only_hints_match_write_prefix_enforcement(typed):
    """Annotations must not drift from the real read/write classification."""

    for name, hints in typed.TOOL_ANNOTATIONS.items():
        if name in ("npm_discover", "npm_call"):
            continue  # meta tools are classified explicitly below
        is_write = name.startswith(typed.WRITE_TOOL_PREFIXES)
        assert hints["readOnlyHint"] is (not is_write), name


def test_meta_tool_annotations_are_honest(typed):
    discover = typed.TOOL_ANNOTATIONS["npm_discover"]
    # Pure local catalogue lookup: read-only, no external world.
    assert discover["readOnlyHint"] is True
    assert discover["openWorldHint"] is False
    call = typed.TOOL_ANNOTATIONS["npm_call"]
    # Runtime dispatch varies: conservatively non-read-only and destructive.
    assert call["readOnlyHint"] is False
    assert call["destructiveHint"] is True
    assert call["idempotentHint"] is False


def test_destructive_and_idempotent_classification(typed):
    for name, hints in typed.TOOL_ANNOTATIONS.items():
        if name.startswith("npm_delete_") or name.startswith("npm_disable_"):
            assert hints["destructiveHint"] is True, name
        if name.startswith("npm_update_"):
            # PUT replaces set-shaped fields wholesale (locations, items, ...).
            assert hints["destructiveHint"] is True, name
        if name.startswith(("npm_create_", "npm_enable_", "npm_renew_", "npm_update_", "npm_delete_", "npm_disable_")):
            assert hints["idempotentHint"] is False, name
        if hints["readOnlyHint"] and name != "npm_discover":
            assert hints["idempotentHint"] is True, name
            assert hints["openWorldHint"] is True, name


def test_acme_reachability_check_is_read_only(typed):
    """npm_test_http_challenge only probes domains upstream (no mutation)."""

    assert typed.TOOL_ANNOTATIONS["npm_test_http_challenge"]["readOnlyHint"] is True


# --- hints never substitute for enforcement ----------------------------------
def test_annotations_do_not_change_read_only_enforcement(typed):
    typed._READ_ONLY = True
    # A write tool stays blocked even though nothing consults the catalogue.
    blocked = typed.mcp._tool_manager._tools["npm_delete_stream"].fn(id=7)
    assert blocked["error_type"] == "read_only"
    # A read tool still runs.
    allowed = typed.mcp._tool_manager._tools["npm_list_streams"].fn()
    assert allowed["ok"] is True
    # Lying in the catalogue cannot re-enable a blocked write.
    typed.TOOL_ANNOTATIONS["npm_delete_stream"]["readOnlyHint"] = True
    blocked = typed.mcp._tool_manager._tools["npm_delete_stream"].fn(id=7)
    assert blocked["error_type"] == "read_only"


def test_write_tools_blocked_via_npm_call_in_read_only(meta):
    meta._READ_ONLY = True
    res = call_registered(meta, "npm_call", tool="npm_delete_proxy_host", args={"id": 5})
    assert res["error_type"] == "read_only"
    res = call_registered(meta, "npm_call", tool="npm_list_proxy_hosts", args={})
    assert res["ok"] is True


# --- surfaced to clients ------------------------------------------------------
def test_tools_list_over_stdio_carries_annotations():
    proc = spawn_server({})
    rpc = StdioRPC(proc)
    try:
        tools = {t["name"]: t for t in mcp_tools_list(rpc)}
    finally:
        rpc.close()
    reference = load_server()
    try:
        for name in (
            "npm_list_proxy_hosts",  # read
            "npm_create_stream",  # create
            "npm_update_proxy_host",  # update
            "npm_delete_proxy_host",  # delete
            "npm_enable_proxy_host",  # enable
            "npm_disable_proxy_host",  # disable
            "npm_renew_certificate",  # renew
        ):
            annotations = tools[name].get("annotations")
            assert annotations, name
            assert annotations == {k: v for k, v in reference.TOOL_ANNOTATIONS[name].items()}, name
    finally:
        reference._close_client()


def test_npm_discover_returns_catalogue_annotations(meta):
    result = call_registered(meta, "npm_discover", query="")
    assert result["ok"] is True
    by_name = {t["name"]: t for t in result["tools"]}
    for name, entry in by_name.items():
        annotations = entry.get("annotations")
        assert annotations, name
        assert annotations == {k: v for k, v in meta.TOOL_ANNOTATIONS[name].items()}, name
    # The two meta-tools themselves are annotated in tools/list too.
    registered = meta.mcp._tool_manager._tools
    for name in ("npm_discover", "npm_call"):
        dumped = registered[name].annotations.model_dump(by_alias=True, exclude_none=True)
        assert dumped == {k: v for k, v in meta.TOOL_ANNOTATIONS[name].items()}, name