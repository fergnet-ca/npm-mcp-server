"""Shared test infrastructure for the npm-mcp-server regression suite.

Design goals (issue #3 acceptance criteria):
- Deterministic, no network access to a live NPM: every HTTP call to NPM goes
  through a fake NPM API (``FakeNPM``) served either via ``httpx.MockTransport``
  (in-process) or a stdlib ``ThreadingHTTPServer`` (subprocess transports).
- Synthetic credentials only: ``FAKE_EMAIL``/``FAKE_PASSWORD``/tokens never come
  from the environment or ``~/.hermes/.env`` (``reload_server`` pins every
  server-read env var explicitly, and ``load_dotenv(override=False)`` cannot
  clobber them).
- Isolated registries: ``server.py`` decides its tool surface at import time,
  so each test reloads the module with its own environment (fresh
  ``MCPServer``, fresh ``_TOOL_REGISTRY``, fresh auth/config/client state).
"""
from __future__ import annotations

import asyncio
import importlib.util
import itertools
import json
import os
import re
import selectors
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# --- Synthetic configuration (never real secrets) ---------------------------
FAKE_BASE_URL = "http://npm.fake.internal"
FAKE_EMAIL = "mcp-test@example.com"
FAKE_PASSWORD = "synthetic-password-123"
FAKE_TOKEN_PREFIX = "fake-jwt"
# Built at runtime from fragments: a long hex-ish literal would be truncated
# by secret-masking layers, and U+2026 in it breaks ascii header encoding.
FAKE_BEARER = "synthetic-bearer-" + "0123456789abcdef" * 2  # 50 chars >= 32 minimum

# Env vars server.py reads; load_server pins ALL of them so host state
# (~/.hermes/.env, shell exports) can never leak into a test run.
_SERVER_ENV_KEYS = (
    "NPM_API_BASE_URL",
    "NPM_API_EMAIL",
    "NPM_API_PASSWORD",
    "NPM_API_VERIFY_SSL",
    "NPM_API_TIMEOUT_SECONDS",
    "MCP_META_TOOLS",
    "MCP_TRANSPORT",
    "MCP_TOOLS_ALLOW",
    "MCP_TOOLS_DENY",
    "MCP_TOOLS_POLICY_STRICT",
    "NPM_READ_ONLY",
    "API_ACCESS_TOKEN",
    "MCP_HOST",
    "MCP_PORT",
    "MCP_HTTP_MAX_BODY_BYTES",
    "MCP_ALLOWED_HOSTS",
    "MCP_ALLOWED_ORIGINS",
)

_load_counter = itertools.count()


def load_server(**env: str):
    """Execute server.py into a genuinely fresh module with ``env`` pinned.

    Unlike importlib.reload (which mutates one shared module object), each
    call produces an isolated module: new MCPServer, new _TOOL_REGISTRY, new
    auth/config/client globals. The tool surface follows MCP_META_TOOLS in the
    pinned environment.
    """
    base = {
        "NPM_API_BASE_URL": FAKE_BASE_URL,
        "NPM_API_EMAIL": FAKE_EMAIL,
        "NPM_API_PASSWORD": FAKE_PASSWORD,
        "NPM_API_VERIFY_SSL": "",
        "NPM_API_TIMEOUT_SECONDS": "",
        "MCP_META_TOOLS": "",
        "MCP_TRANSPORT": "",
        "MCP_TOOLS_ALLOW": "",
        "MCP_TOOLS_DENY": "",
        "MCP_TOOLS_POLICY_STRICT": "",
        "NPM_READ_ONLY": "",
        "API_ACCESS_TOKEN": FAKE_BEARER,
        "MCP_HOST": "127.0.0.1",
        "MCP_PORT": "",
        "MCP_HTTP_MAX_BODY_BYTES": "",
        "MCP_ALLOWED_HOSTS": "",
        "MCP_ALLOWED_ORIGINS": "",
    }
    base.update(env)
    # NOTE: env stays pinned for the remainder of the test (the autouse
    # _restore_env fixture restores the pre-test state); module globals like
    # _config() read os.environ lazily at call time.
    for key, value in base.items():
        os.environ[key] = value
    spec = importlib.util.spec_from_file_location(
        f"server_under_test_{next(_load_counter)}", REPO_ROOT / "server.py"
    )
    module = importlib.util.module_from_spec(spec)
    # Register BEFORE exec: server.py installs its backwards-compatibility
    # module class (legacy mutable globals -> per-build ServerState) via
    # sys.modules[__name__].
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def call_registered(server, name: str, **kwargs):
    """Invoke a registered tool handler directly (bypassing JSON-RPC)."""
    tool = server.mcp._tool_manager._tools[name]
    result = tool.fn(**kwargs)
    if asyncio.iscoroutine(result):
        return asyncio.run(result)
    return result


GOLDEN_PATH = Path(__file__).parent / "golden" / "contract.json"
_golden_cache: dict | None = None


def golden() -> dict:
    """The committed golden contract snapshot (single source of truth for
    expected tool counts/names). Regenerate with UPDATE_GOLDEN=1 after an
    approved contract change (e.g. t_0f454251 removing npm_get)."""
    global _golden_cache
    if _golden_cache is None:
        _golden_cache = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    return _golden_cache


def golden_tool_count() -> int:
    return golden()["typed"]["tool_count"]


def golden_tool_names() -> set[str]:
    return {t["name"] for t in golden()["typed"]["tools"]}


def boot(server, *, apply_policy: bool = True):
    """Replicate _main()'s startup wiring for in-process policy tests."""
    if apply_policy:
        server._READ_ONLY = server._env_flag("NPM_READ_ONLY")
        server._apply_tool_policy(
            server._csv_env("MCP_TOOLS_ALLOW"), server._csv_env("MCP_TOOLS_DENY")
        )
    return server


@pytest.fixture(autouse=True)
def _restore_env():
    """Restore all server-read env vars after each test."""
    saved = {key: os.environ.get(key) for key in _SERVER_ENV_KEYS}
    yield
    for key, value in saved.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


# --- Fake NPM API -----------------------------------------------------------
_ITEM_RE = re.compile(r"^/api/nginx/(?P<res>[a-z-]+)(?:/(?P<id>\d+)(?:/(?P<action>[a-z]+))?)?$")


def _presets() -> dict:
    return {
        "users": {
            "me": {
                "id": 1,
                "name": "Test Admin",
                "nickname": "tadmin",
                "email": FAKE_EMAIL,
                "roles": ["admin"],
                "is_disabled": False,
                # Secret-bearing field: issue #2 redaction must mask the
                # secret while preserving the non-sensitive auth type.
                "auth": {"type": "password", "secret": "synthetic-user-secret"},
            },
            "2": {
                "id": 2,
                "name": "Existing User",
                "nickname": "euser",
                "email": "existing@example.com",
                "roles": ["user"],
                "is_disabled": False,
            },
        },
        "proxy-hosts": {
            "5": {
                "id": 5,
                "domain_names": ["app.fake.internal"],
                "forward_scheme": "http",
                "forward_host": "10.0.0.5",
                "forward_port": 8085,
                "access_list_id": None,
                "certificate_id": 9,
                "ssl_forced": True,
                "caching_enabled": False,
                "block_exploits": True,
                "allow_websocket_upgrade": False,
                "http2_support": False,
                "hsts_enabled": False,
                "hsts_subdomains": False,
                "trust_forwarded_proto": False,
                "advanced_config": "",
                "meta": {"owner": 1},
            },
        },
        "redirection-hosts": {
            "4": {
                "id": 4,
                "domain_names": ["old.fake.internal"],
                "forward_scheme_name": "auto",
                "forward_http_code": 301,
                "forward_domain_name": "new.fake.internal",
                "forwarded_for": None,
                "preserve_path": False,
                "certificate_id": None,
                "ssl_forced": False,
                "hsts_enabled": False,
                "hsts_subdomains": False,
                "http2_support": False,
                "block_exploits": False,
                "advanced_config": "",
            },
        },
        "dead-hosts": {
            "6": {"id": 6, "domain_names": ["gone.fake.internal"], "certificate_id": None},
        },
        "certificates": {
            "9": {
                "id": 9,
                "nice_name": "fake-cert",
                "domain_names": ["app.fake.internal"],
                "provider": "letsencrypt",
                "expires_on": "2027-01-01T00:00:00Z",
            },
        },
        "access-lists": {
            "3": {
                "id": 3,
                "name": "fake-acl",
                "satisfy_any": False,
                "pass_auth": False,
                # Secret-bearing items: issue #2 redaction masks the password.
                "items": [{"id": 30, "username": "alice", "password": "synthetic-acl-password"}],
            },
        },
        "streams": {
            "7": {"id": 7, "incoming_port": 3306, "forwarding_host": "db.fake.internal", "forwarding_port": 3306},
        },
    }


class FakeNPM:
    """Transport-agnostic fake of the Nginx Proxy Manager REST API.

    ``dispatch`` returns ``(status, json_body, content_type)``; adapters turn
    that into an ``httpx.Response`` (MockTransport) or a real TCP response
    (ThreadingHTTPServer). ``requests`` records every call for route/payload
    assertions. ``overrides`` and ``raise_on`` inject errors/timeouts.
    """

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.overrides: dict = {}  # (method, path) -> (status, body[, ctype]) | callable
        self.raise_on: dict = {}  # (method, path) -> Exception to raise
        self.login_count = 0
        self._next_id = 100
        self._lock = threading.Lock()
        self.presets = _presets()
        # Per-resource item stores, seeded from presets (id keys as str).
        self.stores: dict[str, dict[str, dict]] = {
            res: dict(items) for res, items in self.presets.items()
        }

    # -- helpers -------------------------------------------------------------
    def _record(self, method: str, path: str, query, body, bearer) -> None:
        with self._lock:
            self.requests.append(
                {"method": method, "path": path, "query": query, "body": body, "bearer": bearer}
            )

    def next_id(self) -> int:
        with self._lock:
            self._next_id += 1
            return self._next_id

    # -- routing -------------------------------------------------------------
    def dispatch(self, method: str, path: str, query=None, body=None, bearer=None):
        self._record(method, path, query, body, bearer)
        key = (method, path)
        override = self.overrides.get(key)
        if override is not None:
            if callable(override):
                result = override(self, method, path, query, body, bearer)
                if len(result) == 2:
                    return result[0], result[1], "application/json"
                return result
            status, payload = override[0], override[1]
            ctype = override[2] if len(override) > 2 else "application/json"
            return status, payload, ctype
        raised = self.raise_on.get(key)
        if raised is not None:
            raise raised

        if path == "/api/tokens":
            with self._lock:
                self.login_count += 1
                token = f"{FAKE_TOKEN_PREFIX}-{self.login_count}"
            if not (body or {}).get("identity") or not (body or {}).get("secret"):
                return 400, {"error": "identity and secret required"}, "application/json"
            return 200, {"token": token}, "application/json"

        # Everything else requires a bearer token (mirrors real NPM behaviour).
        if not (bearer or "").startswith("Bearer "):
            return 401, {"error": "unauthenticated"}, "application/json"

        if path == "/api/users":
            if method == "POST":
                user_id = self.next_id()
                record = {"id": user_id, **(body or {})}
                self.stores.setdefault("users", {})[str(user_id)] = record
                return 200, record, "application/json"
            users = list(self.stores.get("users", {}).values())
            return 200, users, "application/json"
        if path == "/api/users/me":
            me = self.stores.get("users", {}).get("me")
            return (200, me, "application/json") if me else (404, {"error": "not found"}, "application/json")
        if path.startswith("/api/users/"):
            uid = path.rsplit("/", 1)[-1]
            store = self.stores.get("users", {})
            record = store.get(uid)
            if record is None and uid.isdigit():
                record = {"id": int(uid)}
            if record is None:
                return 404, {"error": "not found"}, "application/json"
            if method == "PUT":
                record = {**record, **(body or {})}
                store[uid] = record
                return 200, record, "application/json"
            if method == "DELETE":
                store.pop(uid, None)
                return 200, {"msg": "deleted"}, "application/json"
            return 200, record, "application/json"

        if path == "/api/settings":
            return 200, {"default-site": {"id": "default-site", "value": "congratulations"}}, "application/json"
        if path.startswith("/api/settings/"):
            sid = path.rsplit("/", 1)[-1]
            if method == "PUT":
                return 200, {"id": sid, **(body or {})}, "application/json"
            return 200, {"id": sid, "value": "congratulations"}, "application/json"

        if path == "/api/reports/hosts":
            return 200, {"total": 1, "hosts": [{"id": 5}]}, "application/json"
        if path == "/api/audit-log":
            return (
                200,
                [{"id": i, "user_name": "tadmin", "meta_data": {}} for i in range(3)],
                "application/json",
            )

        match = _ITEM_RE.match(path)
        if match and match.group("res") in self.stores:
            res = match.group("res")
            item_id = match.group("id")
            action = match.group("action")
            store = self.stores[res]
            if item_id is None:  # collection
                if method == "GET":
                    return 200, list(store.values()), "application/json"
                if method == "POST":
                    new_id = self.next_id()
                    record = {"id": new_id, **(body or {})}
                    store[str(new_id)] = record
                    return 200, record, "application/json"
            else:  # item
                record = store.get(item_id)
                if record is None:
                    return 404, {"error": "not found"}, "application/json"
                if action:  # /enable, /disable
                    return 200, {"msg": f"{res}/{item_id} {action} ok"}, "application/json"
                if method == "GET":
                    return 200, record, "application/json"
                if method == "PUT":
                    # NPM partial-patch semantics: unspecified fields persist.
                    record = {**record, **(body or {})}
                    store[item_id] = record
                    return 200, record, "application/json"
                if method == "DELETE":
                    store.pop(item_id, None)
                    return 200, {"msg": "deleted"}, "application/json"

        return 404, {"error": f"fake npm: unhandled {method} {path}"}, "application/json"

    # -- adapters ------------------------------------------------------------
    def transport(self) -> httpx.MockTransport:
        def handle(request: httpx.Request) -> httpx.Response:
            status, payload, ctype = self.dispatch(
                request.method.value if hasattr(request.method, "value") else str(request.method),
                request.url.path,
                dict(request.url.params),
                json.loads(request.content) if request.content else None,
                request.headers.get("authorization"),
            )
            return httpx.Response(status, json=payload, headers={"content-type": ctype})

        return httpx.MockTransport(handle)

    def http_server(self) -> ThreadingHTTPServer:
        npm = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:  # keep pytest output clean
                pass

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                path, _, qs = self.path.partition("?")
                try:
                    status, payload, ctype = npm.dispatch(
                        method, path, dict(parse_qsl(qs)), body, self.headers.get("authorization")
                    )
                except Exception:
                    status, payload, ctype = 500, {"error": "fake internal"}, "application/json"
                raw = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", ctype)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server


@pytest.fixture
def fake_npm() -> FakeNPM:
    return FakeNPM()


@pytest.fixture
def npm_server(fake_npm):
    """Fake NPM reachable over real TCP (for subprocess transport tests)."""
    server = fake_npm.http_server()
    yield server
    server.shutdown()
    server.server_close()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def spawn_server(env_overrides: dict, *, cwd: Path = REPO_ROOT) -> subprocess.Popen:
    """Launch server.py in a fresh process with synthetic env."""
    env = dict(os.environ)
    env.update(env_overrides)
    env.setdefault("PYTHONUNBUFFERED", "1")
    return subprocess.Popen(
        [sys.executable, str(cwd / "server.py")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=str(cwd),
    )


class StdioRPC:
    """Minimal newline-delimited JSON-RPC client over a server's stdio."""

    def __init__(self, proc: subprocess.Popen, timeout: float = 20.0) -> None:
        self.proc = proc
        self.timeout = timeout
        self._next_id = 0

    def _send(self, payload: dict) -> None:
        self.proc.stdin.write((json.dumps(payload) + "\n").encode())
        self.proc.stdin.flush()

    def call(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        req_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read().decode(errors="replace")
                raise AssertionError(f"server exited early (rc={self.proc.returncode}):\n{stderr}")
            ready = selectors.DefaultSelector()
            ready.register(self.proc.stdout, selectors.EVENT_READ)
            if not ready.select(0.2):
                ready.close()
                continue
            ready.close()
            line = self.proc.stdout.readline()
            if not line:
                continue
            try:
                message = json.loads(line.decode())
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if message.get("id") == req_id:
                return message
        raise AssertionError(f"timed out waiting for response to {method}")

    def notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def mcp_tools_list(rpc: StdioRPC) -> list[dict]:
    """initialize + notifications/initialized + tools/list over stdio."""
    init = rpc.call(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "pytest-client", "version": "0"},
        },
    )
    assert "result" in init, init
    rpc.notify("notifications/initialized")
    listing = rpc.call("tools/list", {})
    assert "result" in listing, listing
    return listing["result"]["tools"]


class HttpMcpClient:
    """Raw streamable-HTTP JSON-RPC client (same pattern as the image smoke)."""

    def __init__(self, base_url: str, token: str | None = FAKE_BEARER) -> None:
        self.base = base_url.rstrip("/")
        self.token = token
        self.session: str | None = None
        self.client = httpx.Client(timeout=10)

    def post(self, body: dict) -> tuple[int, dict, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.token is not None:
            headers["Authorization"] = f"Bearer {self.token}"
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        resp = self.client.post(self.base + "/mcp", content=json.dumps(body), headers=headers)
        session = resp.headers.get("mcp-session-id")
        if session:
            self.session = session
        text = resp.text
        if "event-stream" in resp.headers.get("content-type", ""):
            for line in text.splitlines():
                if line.startswith("data:"):
                    text = line[5:].strip()
                    break
        try:
            parsed = json.loads(text) if text else {}
        except json.JSONDecodeError:
            parsed = {"raw_text": text}
        return resp.status_code, parsed, text

    def call(self, method: str, params: dict | None = None, req_id: int = 1) -> tuple[int, dict]:
        status, parsed, _ = self.post(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        )
        return status, parsed

    def close(self) -> None:
        self.client.close()