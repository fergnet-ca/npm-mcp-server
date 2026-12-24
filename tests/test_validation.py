"""Input validation: pure validator helpers and tool-level validation envelopes."""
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


# --- pure validators ----------------------------------------------------------
def test_validate_id(client):
    assert client._validate_id("id", None) is None
    assert client._validate_id("id", 7) == 7
    with pytest.raises(ValueError, match="positive integer"):
        client._validate_id("id", 0)
    with pytest.raises(ValueError, match="positive integer"):
        client._validate_id("id", -3)


def test_validate_port(client):
    assert client._validate_port(None) is None
    assert client._validate_port(1) == 1
    assert client._validate_port(65535) == 65535
    with pytest.raises(ValueError, match="between 1 and 65535"):
        client._validate_port(0, "port")
    with pytest.raises(ValueError, match="between 1 and 65535"):
        client._validate_port(65536, "port")


def test_validate_http_code(client):
    assert client._validate_http_code(301) == 301
    assert client._validate_http_code(308) == 308
    with pytest.raises(ValueError, match="300 and 308"):
        client._validate_http_code(299)
    with pytest.raises(ValueError, match="300 and 308"):
        client._validate_http_code(404)


def test_validate_expand(client):
    assert client._validate_expand(None, {"owner"}) is None
    assert client._validate_expand("owner", {"owner", "items"}) == "owner"
    with pytest.raises(ValueError, match="expand must be one of"):
        client._validate_expand("bogus", {"owner", "items"})


def test_validate_api_path(client):
    assert client._validate_api_path("/users") == "/users"
    assert client._validate_api_path("users") == "/users"  # leading slash added
    assert client._validate_api_path("  /users  ") == "/users"
    with pytest.raises(ValueError, match="path is required"):
        client._validate_api_path("")
    with pytest.raises(ValueError, match="not a full URL"):
        client._validate_api_path("https://evil.example/users")
    with pytest.raises(ValueError, match="not a full URL"):
        client._validate_api_path("http://npm.fake.internal/users")


def test_validate_user_id(client):
    assert client._validate_user_id("me") == "me"
    assert client._validate_user_id(" 7 ") == "7"
    for bad in ("", "0", "-1", "abc", "1.5"):
        with pytest.raises(ValueError, match="'me' or a positive integer"):
            client._validate_user_id(bad)


def test_clean_domain_names(client):
    assert client._clean_domain_names(None) is None
    assert client._clean_domain_names([" a.example ", ""]) == ["a.example"]
    with pytest.raises(ValueError, match="required"):
        client._clean_domain_names(None, required=True)
    with pytest.raises(ValueError, match="at least one non-empty"):
        client._clean_domain_names(["", "  "], required=True)
    with pytest.raises(ValueError, match="at least one non-empty"):
        client._clean_domain_names([""])


def test_validate_cert_ref(client):
    assert client._validate_cert_ref("certificate_id", "new") == "new"
    assert client._validate_cert_ref("certificate_id", 4) == 4
    with pytest.raises(ValueError, match="positive integer or 'new'"):
        client._validate_cert_ref("certificate_id", 0)


def test_require_update_payload(client):
    with pytest.raises(ValueError, match="At least one proxy host field"):
        client._require_update_payload({}, "proxy host")
    assert client._require_update_payload({"a": 1}, "proxy host") == {"a": 1}


def test_sanitize_access_list_items(client):
    assert client._sanitize_access_list_items(None) is None
    assert client._sanitize_access_list_items(
        [{"username": " alice ", "password": "p"}]
    ) == [{"username": "alice", "password": "p"}]
    with pytest.raises(ValueError, match="username and password"):
        client._sanitize_access_list_items([{"username": "alice"}])
    with pytest.raises(ValueError, match="must not be blank"):
        client._sanitize_access_list_items([{"username": " ", "password": "p"}])


def test_sanitize_access_list_clients(client):
    assert client._sanitize_access_list_clients(
        [{"address": "10.0.0.1", "directive": "allow"}]
    ) == [{"address": "10.0.0.1", "directive": "allow"}]
    with pytest.raises(ValueError, match="address and directive"):
        client._sanitize_access_list_clients([{"address": "10.0.0.1"}])
    with pytest.raises(ValueError, match="'allow' or 'deny'"):
        client._sanitize_access_list_clients([{"address": "10.0.0.1", "directive": "maybe"}])


def test_build_user_payload_roles(client):
    payload = client._build_user_payload(name="n", nickname="nk", email="e", roles=["admin", "user"])
    assert payload["roles"] == ["admin", "user"]
    with pytest.raises(ValueError, match="roles must be from"):
        client._build_user_payload(name="n", nickname="nk", email="e", roles=["admin", "root"])
    with pytest.raises(ValueError, match="roles must not be empty"):
        client._build_user_payload(name="n", nickname="nk", email="e", roles=[" "])


def test_build_setting_payload(client):
    assert client._build_setting_payload(value="404") == {"value": "404"}
    assert client._build_setting_payload(redirect_domain="x.example") == {"meta": {"redirect": "x.example"}}
    with pytest.raises(ValueError, match="value must be one of"):
        client._build_setting_payload(value="bogus")
    with pytest.raises(ValueError, match="redirect_domain must not be blank"):
        client._build_setting_payload(redirect_domain=" ")


def test_build_certificate_payload_mutual_exclusion(client):
    # letsencrypt + inline certificate is rejected
    with pytest.raises(ValueError, match="only valid for provider='other'"):
        client._build_certificate_payload("letsencrypt", ["a.example"], certificate="c", certificate_key="k")
    # other requires certificate+key
    with pytest.raises(ValueError, match="required for provider='other'"):
        client._build_certificate_payload("other")
    # other rejects dns-challenge fields
    with pytest.raises(ValueError, match="only valid for provider='letsencrypt'"):
        client._build_certificate_payload("other", certificate="c", certificate_key="k", dns_challenge=True)
    with pytest.raises(ValueError, match="zero or greater"):
        client._build_certificate_payload("letsencrypt", ["a.example"], propagation_seconds=-1)


# --- tool-level validation envelopes ------------------------------------------
def test_tool_validation_error_envelope(client):
    result = client.npm_update_proxy_host(id=0)
    assert result["ok"] is False
    assert result["error_type"] == "validation_error"
    assert "positive integer" in result["message"]


def test_npm_get_rejects_full_url(client, fake_npm):
    if "npm_get" not in client.mcp._tool_manager._tools:
        pytest.skip("npm_get removed by t_0f454251; _validate_api_path tests above still cover the logic")
    result = client.npm_get("https://evil.example/api/users")
    assert result["ok"] is False
    assert result["error_type"] == "validation_error"
    assert not any(r["method"] == "GET" for r in fake_npm.requests)


def test_expand_validation_via_validator(client):
    with pytest.raises(ValueError, match="expand must be one of"):
        client._validate_expand("bogus", {"owner", "certificate", "access_list"})
    assert client._validate_expand("certificate", {"owner", "certificate", "access_list"}) == "certificate"