"""Secret redaction — CURRENT BEHAVIOUR BASELINE (issue #2 will change this).

Issue #3 asks for tests covering "secret redaction"; redaction itself is issue
#2's deliverable. These tests pin today's behaviour so the #2 card has an
honest regression anchor: upstream secret-bearing fields are returned VERBATIM
in tool data, while the server's own login credentials and bearer token never
appear in results. When #2 lands, update these tests deliberately (they will
fail otherwise — that is the point).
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


def test_upstream_secret_fields_returned_verbatim_baseline(client, fake_npm):
    result = client.npm_get_user("me")
    assert result["ok"] is True
    secret = result["data"]["auth"]["secret"]
    assert secret == "synthetic-user-secret"  # NOT masked: current baseline


def test_access_list_item_passwords_verbatim_baseline(client, fake_npm):
    result = client.npm_get_access_list(id=3)
    assert result["ok"] is True
    passwords = [item["password"] for item in result["data"]["items"]]
    assert passwords == ["synthetic-acl-password"]  # NOT masked: baseline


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