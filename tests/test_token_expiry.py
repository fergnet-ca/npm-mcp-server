"""Token expiry + timeout configuration (issue #8).

Fake-clock tests cover expiry-driven cache timing, refresh shortly before
expiry, bounded-TTL fallback for absent/invalid exp, concurrent single login,
the one bounded retry on auth failure (and no repeat after ambiguous transport
failures), NPM_API_TIMEOUT_SECONDS validation reaching the httpx client, and
the longer explicit certificate-operation timeout.
"""
from __future__ import annotations

import base64
import json
import threading

import httpx
import pytest

from conftest import load_server, spawn_server


class FakeClock:
    """Deterministic replacement for the server module's ``time``."""

    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def time(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_jwt(exp=None, extra: dict | None = None) -> str:
    claims = {"sub": "pytest", **(extra or {})}
    if exp is not None:
        claims["exp"] = exp
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"hdr.{payload}.sig"


@pytest.fixture
def client(fake_npm, monkeypatch):
    server = load_server()
    server._CLIENT = httpx.Client(transport=fake_npm.transport())
    clock = FakeClock()
    monkeypatch.setattr(server, "time", clock)
    yield server, clock
    server._close_client()


def _login_with(server, fake_npm, token):
    fake_npm.overrides[("POST", "/api/tokens")] = (200, {"token": token}, "application/json")
    return server._authenticate()


def token_logins(fake_npm) -> int:
    """Count recorded login POSTs (overrides bypass login_count)."""
    return sum(1 for r in fake_npm.requests if r["path"] == "/api/tokens")


# --- expiry-driven cache timing -------------------------------------------------
def test_jwt_exp_drives_cache_timing(client, fake_npm):
    server, clock = client
    result = _login_with(server, fake_npm, make_jwt(exp=clock.now + 3600))
    assert result["ok"] and result["token_cached"] is False
    # Cached until shortly BEFORE the real expiry (refresh margin).
    assert result["expires_at_epoch"] == pytest.approx(clock.now + 3600 - server.TOKEN_REFRESH_MARGIN_SECONDS)
    cached = server._authenticate()
    assert cached["token_cached"] is True
    assert token_logins(fake_npm) == 1


def test_refresh_before_expiry_relogs_in(client, fake_npm):
    server, clock = client
    # Token expires within the refresh margin -> treated as due for refresh.
    result = _login_with(server, fake_npm, make_jwt(exp=clock.now + 10))
    assert result["ok"]
    assert result["expires_at_epoch"] < clock.now  # margin already elapsed
    refreshed = server._authenticate()
    assert refreshed["token_cached"] is False
    assert token_logins(fake_npm) == 2


def test_absent_exp_falls_back_to_bounded_ttl(client, fake_npm):
    server, clock = client
    result = _login_with(server, fake_npm, "fake-jwt-no-exp")
    assert result["ok"]
    assert result["expires_at_epoch"] == pytest.approx(clock.now + server.TOKEN_TTL_SECONDS)


@pytest.mark.parametrize(
    "token",
    [
        "notajwt",  # no dots
        make_jwt.__wrapped__ if hasattr(make_jwt, "__wrapped__") else "a.b.c",  # undecodable payload
        make_jwt(exp="3600"),  # exp not numeric
        make_jwt(exp=True),  # bool is not a valid exp
    ],
)
def test_invalid_exp_falls_back_to_ttl(client, fake_npm, token):
    server, clock = client
    result = _login_with(server, fake_npm, token)
    assert result["ok"]
    assert result["expires_at_epoch"] == pytest.approx(clock.now + server.TOKEN_TTL_SECONDS)


def test_concurrent_requests_single_login_with_expiry_token(client, fake_npm):
    server, clock = client
    _login_with(server, fake_npm, make_jwt(exp=clock.now + 3600))
    server._TOKEN = None
    server._TOKEN_EXPIRES_AT = 0.0
    fake_npm.requests.clear()  # measure only the concurrent batch
    results: list[dict] = []
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        results.append(server._request("GET", "/users"))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert len(results) == 8
    assert all(r["ok"] for r in results)
    assert token_logins(fake_npm) == 1  # AUTH_LOCK serialises; exp token cached once


# --- retry semantics -------------------------------------------------------------
def test_one_bounded_retry_on_auth_failure(client, fake_npm):
    server, _clock = client
    calls = {"n": 0}

    def flaky(npm, method, path, query, body, bearer):
        calls["n"] += 1
        if calls["n"] == 1:
            return 401, {"error": "token expired"}, "application/json"
        return 200, [{"id": 5}], "application/json"

    fake_npm.overrides[("GET", "/api/nginx/proxy-hosts")] = flaky
    result = server._request("GET", "/nginx/proxy-hosts")
    assert result["ok"] is True
    assert calls["n"] == 2  # exactly one retry, bounded
    assert fake_npm.login_count == 2  # forced re-login then retry


def test_no_repeat_after_ambiguous_transport_failure(client, fake_npm):
    server, _clock = client
    fake_npm.raise_on[("GET", "/api/users")] = httpx.ConnectError("connection refused")
    result = server._request("GET", "/users")
    assert result["ok"] is False
    assert "Unexpected error talking to Nginx Proxy Manager." in result["message"]
    # One login, one GET attempt — transport failures are NOT retried.
    assert fake_npm.login_count == 1
    assert sum(1 for r in fake_npm.requests if r["path"] == "/api/users") == 1


# --- timeout configuration ---------------------------------------------------------
class RecordingClient(httpx.Client):
    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.init_kwargs = dict(kwargs)
        self.request_timeouts: list = []

    def request(self, method, url, **kwargs):
        self.request_timeouts.append(kwargs.get("timeout"))
        return super().request(method, url, **kwargs)


def test_timeout_config_reaches_httpx_client(fake_npm, monkeypatch):
    server = load_server(NPM_API_TIMEOUT_SECONDS="45")
    server._CLIENT = None
    monkeypatch.setattr(server.httpx, "Client", RecordingClient)
    http_client = server._get_client()
    assert http_client.init_kwargs["timeout"] == 45.0
    assert http_client.init_kwargs["verify"] is True  # TLS verify retained
    server._close_client()


@pytest.mark.parametrize("value", ["abc", "0", "-5", "99999", "12.5"])
def test_invalid_timeout_config_fails_clearly(fake_npm, value):
    server = load_server(NPM_API_TIMEOUT_SECONDS=value)
    server._CLIENT = None
    with pytest.raises(SystemExit) as excinfo:
        server._get_client()
    assert "NPM_API_TIMEOUT_SECONDS" in str(excinfo.value)
    server._close_client()


def test_startup_fails_fast_on_invalid_timeout():
    proc = spawn_server({"MCP_TRANSPORT": "stdio", "NPM_API_TIMEOUT_SECONDS": "abc"})
    rc = proc.wait(timeout=15)
    assert rc != 0
    stderr = proc.stderr.read().decode(errors="replace")
    assert "NPM_API_TIMEOUT_SECONDS" in stderr


def test_certificate_operations_get_longer_timeout(fake_npm):
    server = load_server()
    server._CLIENT = RecordingClient(transport=fake_npm.transport())
    result = server.npm_create_certificate(provider="other", domain_names=None, certificate="c", certificate_key="k")
    assert result["ok"] is True
    # create: per-request timeout floor; renew: same.
    assert server._CLIENT.request_timeouts[-1] == pytest.approx(server.CERT_TIMEOUT_SECONDS)
    result = server.npm_renew_certificate(id=9)
    assert result["ok"] is True
    assert server._CLIENT.request_timeouts[-1] == pytest.approx(server.CERT_TIMEOUT_SECONDS)
    # Non-cert requests keep the client default (no per-request override).
    server.npm_list_users()
    assert server._CLIENT.request_timeouts[-1] is None
    server._close_client()


def test_certificate_timeout_respects_higher_configured_value(fake_npm):
    server = load_server(NPM_API_TIMEOUT_SECONDS="300")
    server._CLIENT = RecordingClient(transport=fake_npm.transport())
    server.npm_renew_certificate(id=9)
    assert server._CLIENT.request_timeouts[-1] == pytest.approx(300.0)  # max(300, 120)
    server._close_client()