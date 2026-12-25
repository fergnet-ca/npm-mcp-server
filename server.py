#!/usr/bin/env python3
"""Nginx Proxy Manager MCP server — backwards-compatible entrypoint.

One server, two transports (mcp SDK 2.0 required for HTTP mode):

- ``MCP_TRANSPORT=stdio`` (default): stdio transport, for local MCP clients
  (Hermes, Claude Desktop, ...). Credentials come from the process
  environment or ``~/.hermes/.env``.
- ``MCP_TRANSPORT=http``: streamable HTTP transport on ``MCP_HOST:MCP_PORT``
  (default ``0.0.0.0:8080``) at path ``/mcp``. Requires ``API_ACCESS_TOKEN``
  of at least 32 characters (generate with ``openssl rand -hex 32``).
  Unauthenticated requests get a structured 401 JSON error; ``GET /health``
  is open for container healthchecks. Meant to run behind a TLS-terminating
  reverse proxy (the container itself speaks plain HTTP). Issue #6 hardening:
  request bodies are bounded (``MCP_HTTP_MAX_BODY_BYTES``, default 4 MiB;
  oversized bodies get a structured 413 before parsing), and Host/Origin
  validation is opt-in via ``MCP_ALLOWED_HOSTS``/``MCP_ALLOWED_ORIGINS``
  (SDK DNS-rebinding protection); absent Origin is accepted for non-browser
  MCP clients.

Tool policy (any transport):
- ``MCP_TOOLS_ALLOW`` / ``MCP_TOOLS_DENY``: comma-separated tool-name filters.
  Entries are case-sensitive fnmatch globs (``*`` matches any run of
  characters); plain names keep working unchanged. Deny wins over allow.
  Malformed or unmatched patterns fail startup by default; set
  ``MCP_TOOLS_POLICY_STRICT=false`` to downgrade them to warnings.
- ``NPM_READ_ONLY=true``: write tools (classified by the TOOL_ANNOTATIONS
  ``readOnlyHint`` catalogue) are hidden from ``tools/list`` AND from
  ``npm_discover``, and blocked at dispatch with a structured read-only
  error. Read-only filtering applies BEFORE allow/deny filtering.
- ``MCP_META_TOOLS=true``: expose a collapsed two-tool surface
  (``npm_discover`` + ``npm_call``) instead of the typed tools, for clients
  that load every tool schema into context. Default false: typed tools as
  usual. ``MCP_TOOLS_ALLOW``/``MCP_TOOLS_DENY`` filter registered tool names
  in both modes; in meta mode the catalogued names are policy-eligible too:
  excluded tools are hidden from ``npm_discover`` and rejected by
  ``npm_call`` with a ``tool_not_allowed`` error. The two meta-tool names
  stay registered under an allow list of catalogued names; only a deny
  (exact or glob, e.g. ``npm_*``) excludes them — denying both leaves an
  intentionally empty surface.

Upstream TLS: ``NPM_API_VERIFY_SSL=false`` disables certificate verification
for self-signed/local NPM instances (verification is on by default).

Issue #2: the generic ``npm_get`` raw-API tool was REMOVED from the catalogue
(53 -> 52 tools); use the typed tools instead (e.g. ``npm_list_settings``).
All upstream response data and error previews pass through a central recursive
redaction of known secret fields (passwords, secrets, tokens, private keys,
DNS provider credentials, ...); non-sensitive diagnostics are preserved.
Issue #8: the login token cache respects the NPM/JWT ``exp`` claim for timing
(refresh margin included), falling back to a bounded TTL when absent/invalid;
``NPM_API_TIMEOUT_SECONDS`` configures the upstream client timeout.

Module layout (issue #7): the implementation lives in the ``npm_mcp`` package
next to this file — ``config`` (constants + env parsing), ``types`` (shared
Literal aliases), ``annotations`` (issue #1 catalogue + issue #5 write
snapshot), ``redaction`` (issue #2 chokepoints), ``validation`` (payload
builders), ``state`` (per-build mutable ServerState), ``client`` (httpx +
issue #8 token cache + request pipeline), ``registry`` (tool decorator/guard,
meta dispatch, issue #4 policy), ``tools`` (the 52 handlers), ``resources``
(skill:// resources), ``http`` (issue #6 middleware) and ``app`` (build_app).
This file assembles one build per import (``app.build_app``), re-exports the
legacy module-level names, and forwards the legacy mutable globals
(``_CLIENT``, ``_TOKEN``, ``_READ_ONLY``, ``_TOOL_REGISTRY``, the policy sets
and ``time``) onto the per-build state so existing scripts and the golden
contract test suite keep working unchanged.
"""
from __future__ import annotations

import os
import sys
import types
from functools import partial
from pathlib import Path

import httpx  # re-exported: legacy callers/tests patch server.httpx.Client
from dotenv import load_dotenv

from npm_mcp import annotations as _annotations
from npm_mcp import client as _client
from npm_mcp import config as _configmod
from npm_mcp import http as _httpmod
from npm_mcp import redaction as _redaction
from npm_mcp import registry as _registrymod
from npm_mcp import resources as _resourcesmod
from npm_mcp import validation as _validation
from npm_mcp.app import build_app
from npm_mcp.config import (
    APP_NAME,
    APP_VERSION,
    CERT_TIMEOUT_SECONDS,
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_TIMEOUT,
    ENV_PATH,
    MAX_BODY_BYTES_LIMIT,
    MAX_TIMEOUT_SECONDS,
    MIN_API_KEY_LENGTH,
    MIN_TIMEOUT_SECONDS,
    REDACTED,
    SETTING_VALUES,
    TOKEN_REFRESH_MARGIN_SECONDS,
    TOKEN_TTL_SECONDS,
    USER_ROLES,
    WRITE_TOOL_PREFIXES,
)

load_dotenv(ENV_PATH, override=False)

SKILLS_DIR = Path(__file__).resolve().parent / "skills"
_built = build_app(meta_tools=_configmod.env_flag("MCP_META_TOOLS"), skills_dir=SKILLS_DIR)
_STATE = _built.state

# The SDK server instance for this build (legacy module global).
mcp = _built.mcp
_SKILL_RESOURCE_COUNT = _built.resource_count

# Legacy handler re-exports: tests/scripts call server.npm_* directly, and
# every pre-split handler was a module-level attribute.
for _name, _fn in _built.handlers.items():
    globals()[_name] = _fn

# --- Pure re-exports (identical objects to the pre-split module globals) ------
TOOL_ANNOTATIONS = {name: dict(hints) for name, hints in _annotations.TOOL_ANNOTATIONS.items()}
_META_TOOL_NAMES = _annotations.META_TOOL_NAMES
_WRITE_TOOLS = _annotations.WRITE_TOOLS

_env_flag = _configmod.env_flag
_csv_env = _configmod.csv_env
_missing_config = _configmod.missing_config
_needs_configuration = _configmod.needs_configuration
_api_timeout = _configmod.api_timeout
_cert_request_timeout = _configmod.cert_request_timeout
_config = partial(_configmod.config, _STATE)

_is_secret_key = _redaction.is_secret_key
_redact = _redaction.redact
_redact_preview = _redaction.redact_preview
_safe_response_payload = _redaction.safe_response_payload

_omit_none = _validation.omit_none
_with_default_advanced_config = _validation.with_default_advanced_config
_require_update_payload = _validation.require_update_payload
_clean_domain_names = _validation.clean_domain_names
_validate_id = _validation.validate_id
_validate_cert_ref = _validation.validate_cert_ref
_validate_port = _validation.validate_port
_validate_http_code = _validation.validate_http_code
_validate_expand = _validation.validate_expand
_expand_params = _validation.expand_params
_validate_api_path = _validation.validate_api_path
_validate_user_id = _validation.validate_user_id
_build_certificate_payload = _validation.build_certificate_payload
_sanitize_access_list_items = _validation.sanitize_access_list_items
_sanitize_access_list_clients = _validation.sanitize_access_list_clients
_build_access_list_payload = _validation.build_access_list_payload
_build_proxy_host_payload = _validation.build_proxy_host_payload
_build_redirection_host_payload = _validation.build_redirection_host_payload
_build_dead_host_payload = _validation.build_dead_host_payload
_build_stream_payload = _validation.build_stream_payload
_build_user_payload = _validation.build_user_payload
_build_setting_payload = _validation.build_setting_payload

_api_url = _client.api_url
_get_client = partial(_client.get_client, _STATE)
_close_client = partial(_client.close_client, _STATE)
_token_expiry_epoch = _client.token_expiry_epoch
_authenticate = partial(_client.authenticate, _STATE)
_request = partial(_client.request, _STATE)
_list = partial(_client.list_items, _STATE)
_delete = partial(_client.delete, _STATE)
_toggle = partial(_client.toggle, _STATE)

_tool_error = _registrymod.tool_error
_tool_guard = partial(_registrymod.tool_guard, _STATE)
tool = partial(_registrymod.tool_factory, _STATE, mcp)
_pattern_matches = _registrymod.pattern_matches
_policy_excludes = _registrymod.policy_excludes
_malformed_patterns = _registrymod.malformed_patterns
_validate_policy = _registrymod.validate_policy
_apply_tool_policy = partial(_registrymod.apply_tool_policy, _STATE, mcp)
_register_meta_tools = partial(_registrymod.register_meta_tools, _STATE, mcp)

_skill_description = _resourcesmod.skill_description
_make_skill_reader = _resourcesmod.make_skill_reader
_register_skill_resources = partial(_resourcesmod.register_skill_resources, mcp, SKILLS_DIR)

_send_json = _httpmod.send_json
_max_body_bytes = _httpmod.max_body_bytes
_too_large_payload = _httpmod.too_large_payload
_BearerAuthAndHealthMiddleware = _httpmod.BearerAuthAndHealthMiddleware
_structured_413_send = _httpmod.structured_413_send
_transport_security = _httpmod.transport_security
_run_http = partial(_httpmod.run_http, mcp)


# --- Compatibility shim -------------------------------------------------------
# Previous values of legacy mutable attributes, recorded so that undoing a
# monkeypatch (which deletes attributes that were never in the module dict)
# restores the state value instead of raising AttributeError.
_COMPAT_PREVIOUS: dict[str, Any] = {}


class _CompatModule(types.ModuleType):
    """Forward legacy mutable module attributes to this build's ServerState.

    The pre-split server.py kept ``_CLIENT``, ``_TOKEN``, ``_READ_ONLY``,
    ``_TOOL_REGISTRY``, the policy sets and ``time`` as module globals that
    scripts and the test suite patch directly (``server._CLIENT = ...``,
    ``monkeypatch.setattr(server, "time", clock)``). Those names now live on
    the per-build ``ServerState``; this shim keeps both access patterns
    working and per-build isolated. Writes and deletes are forwarded to the
    state; reads always resolve through it, so they reflect internal updates
    (e.g. a refreshed token) rather than a stale module-dict entry.
    """

    _FORWARD = {
        "_CLIENT": "client",
        "_TOKEN": "token",
        "_TOKEN_EXPIRES_AT": "token_expires_at",
        "_ENV_LOADED": "env_loaded",
        "_CONFIG_CACHE": "config_cache",
        "_CONFIG_LOCK": "config_lock",
        "_AUTH_LOCK": "auth_lock",
        "_CLIENT_LOCK": "client_lock",
        "_READ_ONLY": "read_only",
        "_META_TOOLS": "meta_tools",
        "_TOOL_REGISTRY": "tool_registry",
        "_POLICY_EXCLUDED": "policy_excluded",
        "_READ_ONLY_HIDDEN": "read_only_hidden",
        "time": "clock",
    }

    def __setattr__(self, name, value):
        field = self._FORWARD.get(name)
        if field is None:
            super().__setattr__(name, value)
            return
        _COMPAT_PREVIOUS.setdefault(name, getattr(_STATE, field))
        setattr(_STATE, field, value)

    def __getattr__(self, name):
        field = self._FORWARD.get(name)
        if field is None:
            raise AttributeError(name)
        return getattr(_STATE, field)

    def __delattr__(self, name):
        field = self._FORWARD.get(name)
        if field is None:
            super().__delattr__(name)
            return
        if name in _COMPAT_PREVIOUS:
            setattr(_STATE, field, _COMPAT_PREVIOUS.pop(name))


_module = sys.modules.get(__name__)
if _module is not None:
    _module.__class__ = _CompatModule


def _main() -> None:
    load_dotenv(ENV_PATH, override=False)
    _STATE.read_only = _env_flag("NPM_READ_ONLY")
    _apply_tool_policy(_csv_env("MCP_TOOLS_ALLOW"), _csv_env("MCP_TOOLS_DENY"))
    # Issue #8: fail fast on an invalid timeout configuration (any transport).
    _api_timeout()

    transport = (os.getenv("MCP_TRANSPORT") or "stdio").strip().lower()
    if transport == "stdio":
        mcp.run(transport="stdio")
        return
    if transport != "http":
        sys.exit(f"Unknown MCP_TRANSPORT '{transport}' (expected 'stdio' or 'http').")

    token = (os.getenv("API_ACCESS_TOKEN") or "").strip()
    if len(token) < MIN_API_KEY_LENGTH:
        sys.exit(
            "MCP_TRANSPORT=http requires API_ACCESS_TOKEN of at least "
            f"{MIN_API_KEY_LENGTH} characters. Generate one with: openssl rand -hex 32"
        )
    host = (os.getenv("MCP_HOST") or "0.0.0.0").strip() or "0.0.0.0"
    try:
        port = int((os.getenv("MCP_PORT") or "8080").strip())
    except ValueError:
        sys.exit("MCP_PORT must be an integer.")
    if not 1 <= port <= 65535:
        sys.exit("MCP_PORT must be between 1 and 65535.")
    # Issue #6: fail fast on an invalid body-size configuration.
    _max_body_bytes()
    _run_http(host, port, token)


if __name__ == "__main__":
    _main()