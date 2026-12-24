"""Issue #9: multi-value expand support.

Covers back-compat single values, comma-separated strings, lists, duplicate
removal, invalid values, omitted expansion, upstream query encoding, the
per-endpoint relation matrix (audited against upstream NPM and verified live
on 2.17.1), and typed/meta schema consistency.
"""
from __future__ import annotations

import httpx
import pytest

from conftest import boot, call_registered, load_server


@pytest.fixture
def client(fake_npm):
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


def _last_query(fake_npm):
    return fake_npm.requests[-1]["query"]


# --- pure validator ------------------------------------------------------------
def test_validate_expand_back_compat_single(client):
    assert client._validate_expand(None, {"owner"}) is None
    assert client._validate_expand("owner", {"owner", "items"}) == "owner"


def test_validate_expand_list_and_comma_string(client):
    assert client._validate_expand(["owner", "certificate"], {"owner", "certificate"}) == "owner,certificate"
    assert client._validate_expand("owner,access_list", {"owner", "access_list", "certificate"}) == "owner,access_list"


def test_validate_expand_dedupes_preserving_order(client):
    assert client._validate_expand(["certificate", "owner", "certificate"], {"owner", "certificate"}) == "certificate,owner"


def test_validate_expand_rejects_invalid(client):
    with pytest.raises(ValueError, match="expand must be one of"):
        client._validate_expand("bogus", {"owner"})
    with pytest.raises(ValueError, match="expand must be one of"):
        client._validate_expand(["owner", "bogus"], {"owner"})
    with pytest.raises(ValueError, match="string or a list"):
        client._validate_expand(5, {"owner"})


def test_validate_expand_empty_forms(client):
    assert client._validate_expand([], {"owner"}) is None
    assert client._validate_expand(["", "  "], {"owner"}) is None


# --- typed tools: encoding and relation matrix ---------------------------------
def test_list_proxy_hosts_expand_forms(client, fake_npm):
    assert client.npm_list_proxy_hosts(expand="owner")["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner"}
    assert client.npm_list_proxy_hosts(expand=["owner", "certificate"])["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner,certificate"}
    assert client.npm_list_proxy_hosts()["ok"] is True
    assert _last_query(fake_npm) == {}


def test_get_proxy_hosts_expands(client, fake_npm):
    result = client.npm_get_proxy_host(id=5, expand=["owner", "access_list", "certificate"])
    assert result["ok"] is True
    assert fake_npm.requests[-1]["path"] == "/api/nginx/proxy-hosts/5"
    assert _last_query(fake_npm) == {"expand": "owner,access_list,certificate"}


def test_certificates_expand_relations(client, fake_npm):
    result = client.npm_list_certificates(expand=["owner", "proxy_hosts", "streams"])
    assert result["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner,proxy_hosts,streams"}
    result = client.npm_get_certificate(id=9, expand="owner")
    assert result["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner"}


def test_access_lists_relation_matrix(client, fake_npm):
    # list: owner/items/clients only (upstream 500s on proxy_hosts for lists)
    assert client.npm_list_access_lists(expand=["owner", "items", "clients"])["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner,items,clients"}
    bad = client.npm_list_access_lists(expand="proxy_hosts")
    assert bad["error_type"] == "validation_error"
    assert "expand must be one of" in bad["message"]
    # get: proxy_hosts is supported
    assert client.npm_get_access_list(id=3, expand=["items", "clients", "proxy_hosts"])["ok"] is True
    assert _last_query(fake_npm) == {"expand": "items,clients,proxy_hosts"}


def test_hosts_and_streams_expand(client, fake_npm):
    assert client.npm_list_redirection_hosts(expand=["owner", "certificate"])["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner,certificate"}
    assert client.npm_get_redirection_host(id=4, expand="owner")["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner"}
    assert client.npm_list_dead_hosts(expand=["owner", "certificate"])["ok"] is True
    assert client.npm_get_dead_host(id=6, expand="certificate")["ok"] is True
    assert _last_query(fake_npm) == {"expand": "certificate"}
    assert client.npm_list_streams(expand=["owner", "certificate"])["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner,certificate"}
    assert client.npm_get_stream(id=7, expand="owner")["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner"}


def test_users_and_audit_expand(client, fake_npm):
    assert client.npm_list_users(expand=["permissions"])["ok"] is True
    assert _last_query(fake_npm) == {"expand": "permissions"}
    assert client.npm_get_user("me", expand="permissions")["ok"] is True
    assert fake_npm.requests[-1]["path"] == "/api/users/me"
    assert _last_query(fake_npm) == {"expand": "permissions"}
    assert client.npm_get_audit_log(expand=["user"])["ok"] is True
    assert fake_npm.requests[-1]["path"] == "/api/audit-log"
    assert _last_query(fake_npm) == {"expand": "user"}


def test_result_envelope_unchanged_with_expand(client):
    plain = client.npm_list_proxy_hosts()
    expanded = client.npm_list_proxy_hosts(expand=["owner"])
    assert plain["ok"] is expanded["ok"] is True
    assert plain["data"] == expanded["data"]  # FakeNPM ignores expansion; envelope stable


# --- meta mode: identical schemas and validation -------------------------------
def test_meta_expand_matches_typed_encoding(meta, fake_npm):
    res = call_registered(meta, "npm_call", tool="npm_list_proxy_hosts", args={"expand": ["owner", "certificate"]})
    assert res["ok"] is True
    assert _last_query(fake_npm) == {"expand": "owner,certificate"}


def test_meta_invalid_expand_rejected_by_schema(meta, fake_npm):
    res = call_registered(meta, "npm_call", tool="npm_list_proxy_hosts", args={"expand": "bogus"})
    assert res["error_type"] == "validation_error"
    assert res["tool"] == "npm_list_proxy_hosts"
    assert not fake_npm.requests
    res = call_registered(meta, "npm_call", tool="npm_list_access_lists", args={"expand": ["proxy_hosts"]})
    assert res["error_type"] == "validation_error"
    assert not fake_npm.requests


def test_expand_params_in_meta_schemas(meta):
    """New/changed expand params appear in the catalogued (meta) schemas."""

    expected = {
        "npm_get_proxy_host": {"owner", "access_list", "certificate"},
        "npm_get_redirection_host": {"owner", "certificate"},
        "npm_get_dead_host": {"owner", "certificate"},
        "npm_get_stream": {"owner", "certificate"},
        "npm_list_users": {"permissions"},
        "npm_get_user": {"permissions"},
        "npm_get_audit_log": {"user"},
        "npm_list_access_lists": {"owner", "items", "clients"},
        "npm_get_access_list": {"owner", "items", "clients", "proxy_hosts"},
        "npm_list_certificates": {"owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"},
        "npm_get_certificate": {"owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"},
        "npm_list_streams": {"owner", "certificate"},
        "npm_list_proxy_hosts": {"owner", "access_list", "certificate"},
        "npm_list_redirection_hosts": {"owner", "certificate"},
        "npm_list_dead_hosts": {"owner", "certificate"},
    }
    for name, relations in expected.items():
        schema = meta._TOOL_REGISTRY[name]["tool"].parameters
        expand = schema["properties"]["expand"]
        # Union of single-or-list: anyOf branches must include the enum and an
        # array form, and every advertised relation must be in the enum.
        branches = expand.get("anyOf", [expand])
        values: set = set()
        for branch in branches:
            if "enum" in branch:
                values.update(branch["enum"])
            elif "const" in branch:  # single-value Literal compiles to const
                values.add(branch["const"])
        assert values, name
        assert values == relations, (name, values)
        assert any(branch.get("type") == "array" for branch in branches), name


def test_typed_schemas_match_meta_schemas(meta):
    """Typed registration produces identical expand schemas (no drift)."""

    typed_server = load_server()
    typed_server._CLIENT = httpx.Client(transport=__import__("conftest").FakeNPM().transport())
    try:
        for name in meta._TOOL_REGISTRY:
            typed_schema = typed_server.mcp._tool_manager._tools[name].parameters
            meta_schema = meta._TOOL_REGISTRY[name]["tool"].parameters
            assert typed_schema == meta_schema, name
    finally:
        typed_server._close_client()