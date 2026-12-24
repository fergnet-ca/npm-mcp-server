"""Payload construction, partial updates (field preservation), empty-update
rejection, and representative read/write route assertions (issue #3:
"Representative reads and writes use correct API routes and payloads, no actual
mutation outside the fake API")."""
from __future__ import annotations

import httpx
import pytest

from conftest import load_server


@pytest.fixture
def client(fake_npm):
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    yield server
    server._close_client()


def _last_request(fake_npm):
    return fake_npm.requests[-1]


# --- builders -----------------------------------------------------------------
def test_proxy_host_payload_omits_none_and_defaults_advanced_config(client):
    payload = client._build_proxy_host_payload(
        domain_names=["a.example"],
        forward_scheme="http",
        forward_host="10.0.0.1",
        forward_port=80,
        include_default_advanced_config=True,
    )
    assert payload == {
        "domain_names": ["a.example"],
        "forward_scheme": "http",
        "forward_host": "10.0.0.1",
        "forward_port": 80,
        "advanced_config": "",
    }


def test_redirection_host_payload_validates_http_code(client):
    payload = client._build_redirection_host_payload(
        domain_names=["old.example"],
        forward_scheme="auto",
        forward_http_code=301,
        forward_domain_name="new.example",
    )
    assert payload["forward_http_code"] == 301
    assert "preserve_path" not in payload
    with pytest.raises(ValueError, match="300 and 308"):
        client._build_redirection_host_payload(forward_http_code=302 - 300)


def test_stream_payload_passes_meta_through(client):
    payload = client._build_stream_payload(
        incoming_port=3306,
        forwarding_host="db.example",
        forwarding_port=3306,
        meta={"note": "synthetic"},
        domain_names=["db.example"],
    )
    assert payload["meta"] == {"note": "synthetic"}
    assert "tcp_forwarding" not in payload  # None omitted


def test_user_payload_wraps_auth_secret(client):
    payload = client._build_user_payload(
        name="New User", nickname="nuser", email="n@example.com",
        roles=["user"], auth_secret="***",
    )
    assert payload["auth"] == {"type": "password", "secret": "***"}
    assert payload["roles"] == ["user"]


# --- representative routes (read + write) -------------------------------------
def test_list_proxy_host_route_and_expand_encoding(client, fake_npm):
    result = client.npm_list_proxy_hosts(expand="owner")
    assert result["ok"] is True
    req = _last_request(fake_npm)
    assert req["method"] == "GET"
    assert req["path"] == "/api/nginx/proxy-hosts"
    assert req["query"] == {"expand": "owner"}
    assert isinstance(result["data"], list)


def test_create_proxy_host_route_payload(client, fake_npm):
    result = client.npm_create_proxy_host(
        domain_names=["new.fake.internal"],
        forward_scheme="http",
        forward_host="10.0.0.9",
        forward_port=9090,
        ssl_forced=True,
    )
    assert result["ok"] is True
    req = _last_request(fake_npm)
    assert req["method"] == "POST"
    assert req["path"] == "/api/nginx/proxy-hosts"
    assert req["body"]["domain_names"] == ["new.fake.internal"]
    assert req["body"]["forward_port"] == 9090
    assert req["body"]["advanced_config"] == ""  # create default injection
    assert "certificate_id" not in req["body"]  # None omitted


def test_enable_disable_delete_routes(client, fake_npm):
    assert client.npm_enable_proxy_host(id=5)["ok"] is True
    assert _last_request(fake_npm)["path"] == "/api/nginx/proxy-hosts/5/enable"
    assert _last_request(fake_npm)["method"] == "POST"
    assert client.npm_disable_proxy_host(id=5)["ok"] is True
    assert _last_request(fake_npm)["path"] == "/api/nginx/proxy-hosts/5/disable"
    assert client.npm_delete_proxy_host(id=5)["ok"] is True
    assert _last_request(fake_npm)["path"] == "/api/nginx/proxy-hosts/5"
    assert _last_request(fake_npm)["method"] == "DELETE"


def test_renew_certificate_route(client, fake_npm):
    assert client.npm_renew_certificate(id=9)["ok"] is True
    req = _last_request(fake_npm)
    assert req["method"] == "POST"
    assert req["path"] == "/api/nginx/certificates/9/renew"


def test_create_user_route_payload(client, fake_npm):
    result = client.npm_create_user(
        name="New User", nickname="nuser", email="n@example.com",
        roles=["user"], auth_secret="***",
    )
    assert result["ok"] is True
    req = _last_request(fake_npm)
    assert req["method"] == "POST"
    assert req["path"] == "/api/users"
    assert req["body"]["name"] == "New User"
    assert req["body"]["auth"] == {"type": "password", "secret": "***"}


def test_settings_routes(client, fake_npm):
    assert client.npm_list_settings()["ok"] is True
    assert _last_request(fake_npm)["path"] == "/api/settings"
    assert client.npm_update_setting(value="404")["ok"] is True
    req = _last_request(fake_npm)
    assert req["method"] == "PUT"
    assert req["path"] == "/api/settings/default-site"
    assert req["body"] == {"value": "404"}


def test_audit_log_client_side_pagination(client, fake_npm):
    result = client.npm_get_audit_log(limit=2, offset=1)
    assert result["ok"] is True
    assert result["pagination"] == {"limit": 2, "offset": 1, "returned": 2, "total": 3}
    assert len(result["data"]) == 2
    bad = client.npm_get_audit_log(limit=-1)
    assert bad["error_type"] == "validation_error"


# --- partial updates: field preservation --------------------------------------
def test_update_proxy_host_preserves_unspecified_fields(client, fake_npm):
    before = fake_npm.stores["proxy-hosts"]["5"]
    result = client.npm_update_proxy_host(id=5, forward_port=8443)
    assert result["ok"] is True
    req = _last_request(fake_npm)
    assert req["method"] == "PUT"
    assert req["path"] == "/api/nginx/proxy-hosts/5"
    # Only the specified field is sent; everything else is preserved upstream.
    assert req["body"] == {"forward_port": 8443}
    after = fake_npm.stores["proxy-hosts"]["5"]
    assert after["forward_port"] == 8443
    assert after["domain_names"] == before["domain_names"]
    assert after["certificate_id"] == before["certificate_id"]
    assert after["ssl_forced"] == before["ssl_forced"]


def test_update_stream_partial(client, fake_npm):
    result = client.npm_update_stream(id=7, forwarding_port=3307)
    assert result["ok"] is True
    req = _last_request(fake_npm)
    assert req["body"] == {"forwarding_port": 3307}
    assert fake_npm.stores["streams"]["7"]["incoming_port"] == 3306


def test_update_access_list_partial(client, fake_npm):
    result = client.npm_update_access_list(id=3, name="renamed-acl")
    assert result["ok"] is True
    req = _last_request(fake_npm)
    assert req["path"] == "/api/nginx/access-lists/3"
    assert req["body"] == {"name": "renamed-acl"}


def test_update_user_me_partial(client, fake_npm):
    result = client.npm_update_user(user_id="me", nickname="renamed")
    assert result["ok"] is True
    req = _last_request(fake_npm)
    assert req["path"] == "/api/users/me"
    assert req["body"] == {"nickname": "renamed"}


# --- empty-update rejection -----------------------------------------------------
@pytest.mark.parametrize(
    ("call", "resource"),
    [
        (lambda c: c.npm_update_proxy_host(id=5), "proxy host"),
        (lambda c: c.npm_update_stream(id=7), "stream"),
        (lambda c: c.npm_update_access_list(id=3), "access list"),
        (lambda c: c.npm_update_user(user_id="me"), "user"),
        (lambda c: c.npm_update_setting(), "setting"),
        (lambda c: c.npm_update_redirection_host(id=4), "redirection host"),
        (lambda c: c.npm_update_dead_host(id=6), "dead host"),
    ],
)
def test_empty_update_rejected_without_http_call(client, fake_npm, call, resource):
    result = call(client)
    assert result["ok"] is False
    assert result["error_type"] == "validation_error"
    assert f"At least one {resource} field" in result["message"]
    assert not any(r["method"] == "PUT" for r in fake_npm.requests)


def test_locations_replacement_semantics(client, fake_npm):
    # locations replaces the whole set when provided (documented behaviour).
    locations = [{"path": "/api/", "forward_scheme": "http", "forward_host": "10.0.0.1", "forward_port": 80}]
    result = client.npm_update_proxy_host(id=5, locations=locations)
    assert result["ok"] is True
    assert _last_request(fake_npm)["body"] == {"locations": locations}