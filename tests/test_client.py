"""NPM client behaviour: auth caching/refresh, concurrency, upstream errors,
timeouts, and needs-configuration envelopes (issue #3 acceptance list).

All HTTP goes through FakeNPM via httpx.MockTransport — no live NPM, no secrets.
"""
from __future__ import annotations

import threading
import time

import httpx
import pytest

from conftest import FAKE_EMAIL, FAKE_PASSWORD, load_server


@pytest.fixture
def client(fake_npm):
    """A reloaded server module wired to the fake NPM API over MockTransport."""
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    yield server
    server._close_client()


# --- authentication caching / refresh ---------------------------------------
def test_auth_caches_token_single_login(client, fake_npm):
    first = client._authenticate()
    second = client._authenticate()
    assert first["ok"] and first["token_cached"] is False
    assert second["ok"] and second["token_cached"] is True
    assert first["token"] == second["token"]
    assert fake_npm.login_count == 1
    # Correct upstream route + payload for login.
    login = [r for r in fake_npm.requests if r["path"] == "/api/tokens"]
    assert login and login[0]["method"] == "POST"
    assert login[0]["body"] == {"identity": FAKE_EMAIL, "secret": FAKE_PASSWORD}


def test_auth_ttl_is_fixed_ten_minutes_baseline(client):
    # Pins CURRENT behaviour (fixed TOKEN_TTL_SECONDS); issue #8 will change it.
    result = client._authenticate()
    assert abs((result["expires_at_epoch"] - time.time()) - client.TOKEN_TTL_SECONDS) < 5
    assert client.TOKEN_TTL_SECONDS == 600


def test_auth_refreshes_after_expiry(client, fake_npm):
    assert client._authenticate()["ok"]
    client._TOKEN_EXPIRES_AT = time.time() - 1  # simulate expiry
    refreshed = client._authenticate()
    assert refreshed["ok"] and refreshed["token_cached"] is False
    assert refreshed["token"] != client._TOKEN or fake_npm.login_count == 2
    assert fake_npm.login_count == 2


def test_auth_force_refresh(client, fake_npm):
    client._authenticate()
    forced = client._authenticate(force=True)
    assert forced["ok"] and forced["token_cached"] is False
    assert fake_npm.login_count == 2


def test_concurrent_requests_trigger_single_login(client, fake_npm):
    results: list[dict] = []
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        results.append(client._request("GET", "/users"))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert len(results) == 8
    assert all(r["ok"] for r in results), results
    assert fake_npm.login_count == 1  # AUTH_LOCK serialises the first login


# --- auth failure modes -------------------------------------------------------
def test_auth_rejected_credentials(client, fake_npm):
    fake_npm.overrides[("POST", "/api/tokens")] = (401, {"error": "invalid login"})
    result = client._authenticate()
    assert result["ok"] is False
    assert result["status_code"] == 401
    assert "rejected the configured credentials" in result["message"]
    assert result["path"] == "/tokens"


def test_auth_server_error_message(client, fake_npm):
    fake_npm.overrides[("POST", "/api/tokens")] = (500, {"error": "boom"})
    result = client._authenticate()
    assert result["ok"] is False
    assert result["status_code"] == 500
    assert "authentication request failed" in result["message"]


def test_auth_requires_2fa_message(client, fake_npm):
    fake_npm.overrides[("POST", "/api/tokens")] = (200, {"requires_2fa": True})
    result = client._authenticate()
    assert result["ok"] is False
    assert "2FA" in result["message"]
    assert "POST /tokens/2fa" in result["message"]


def test_auth_no_token_in_response(client, fake_npm):
    fake_npm.overrides[("POST", "/api/tokens")] = (200, {"identity": FAKE_EMAIL})
    result = client._authenticate()
    assert result["ok"] is False
    assert "no token was returned" in result["message"]
    assert result["auth_response_keys"] == ["identity"]


def test_auth_unexpected_response_type(client, fake_npm):
    # A JSON array is a valid payload but not a dict -> auth_response_type branch.
    fake_npm.overrides[("POST", "/api/tokens")] = (200, ["unexpected"], "application/json")
    result = client._authenticate()
    assert result["ok"] is False
    assert result["auth_response_type"] == "list"


# --- upstream data errors / timeouts ------------------------------------------
def test_request_http_error_status(client, fake_npm):
    fake_npm.overrides[("GET", "/api/nginx/proxy-hosts")] = (500, {"error": "kaboom"})
    result = client._request("GET", "/nginx/proxy-hosts")
    assert result["ok"] is False
    assert result["status_code"] == 500
    assert "kaboom" in result["response_preview"]
    assert result["path"] == "/nginx/proxy-hosts"


def test_request_timeout_is_structured_error(client, fake_npm):
    fake_npm.raise_on[("GET", "/api/nginx/proxy-hosts")] = httpx.ReadTimeout("npm too slow")
    result = client._request("GET", "/nginx/proxy-hosts")
    assert result["ok"] is False
    assert "Unexpected error talking to Nginx Proxy Manager." in result["message"]
    assert "npm too slow" in result["error"]


def test_request_reauthenticates_on_401(client, fake_npm):
    calls = {"n": 0}

    def flaky(npm, method, path, query, body, bearer):
        calls["n"] += 1
        if calls["n"] == 1:
            return 401, {"error": "token expired"}
        return 200, [{"id": 5}], "application/json"

    fake_npm.overrides[("GET", "/api/nginx/proxy-hosts")] = flaky
    result = client._request("GET", "/nginx/proxy-hosts")
    assert result["ok"] is True
    assert result["data"] == [{"id": 5}]
    assert fake_npm.login_count == 2  # forced re-login then retry


def test_request_needs_configuration(client, fake_npm):
    unconfigured = load_server(
        NPM_API_BASE_URL="", NPM_API_EMAIL="", NPM_API_PASSWORD=""
    )
    unconfigured._CLIENT = httpx.Client(transport=fake_npm.transport())
    result = unconfigured._request("GET", "/users")
    assert result["ok"] is False
    assert result["needs_configuration"] is True
    assert result["missing"] == ["NPM_API_BASE_URL", "NPM_API_EMAIL", "NPM_API_PASSWORD"]
    unconfigured._close_client()


def test_write_tool_guard_maps_value_error(client, fake_npm):
    # validation errors surface as structured envelopes, never exceptions.
    result = client.npm_get_proxy_host(id=0)
    assert result["ok"] is False
    assert result["error_type"] == "validation_error"
    assert "positive integer" in result["message"]


def test_client_defaults_and_verify_escape_hatch(monkeypatch):
    server = load_server()
    recorded: list[dict] = {}

    class RecordingClient(httpx.Client):
        def __init__(self, **kwargs):
            recorded.update(kwargs)
            super().__init__(**kwargs)

    monkeypatch.setattr(server.httpx, "Client", RecordingClient)
    server._CLIENT = None
    http_client = server._get_client()
    assert recorded["timeout"] == server.DEFAULT_TIMEOUT
    assert recorded["verify"] is True
    server._close_client()

    server._CLIENT = None
    monkeypatch.setenv("NPM_API_VERIFY_SSL", "false")
    server._get_client()
    assert recorded["verify"] is False
    server._close_client()