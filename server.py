#!/usr/bin/env python3
"""Nginx Proxy Manager MCP server.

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
"""
from __future__ import annotations

import atexit
import base64
import difflib
import fnmatch
import inspect
import json
import os
import secrets
import sys
import time
from functools import wraps
from pathlib import Path
from threading import Lock
from typing import Any, Callable, Literal, ParamSpec, TypeVar

import httpx
from dotenv import load_dotenv
from pydantic import ValidationError
try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer
    from mcp.server.transport_security import TransportSecuritySettings
    from mcp.types import ToolAnnotations
except ImportError:  # mcp 1.x (stdio only)
    from mcp.server.fastmcp import FastMCP as MCPServer
    from mcp.types import ToolAnnotations
    TransportSecuritySettings = None  # type: ignore[assignment]
try:  # SDK Tool objects: input-schema generation + argument validation (mcp >= 2.0)
    from mcp.server.mcpserver.tools.base import Tool
except ImportError:  # mcp 1.x
    try:
        from mcp.server.fastmcp.tools.base import Tool
    except ImportError:
        Tool = None  # type: ignore[assignment]

APP_NAME = "nginx-proxy-manager"
APP_VERSION = "2026.12.00"
ENV_PATH = Path.home() / ".hermes" / ".env"
DEFAULT_TIMEOUT = 30.0
# Issue #8: upstream client timeout, env-configurable (validated positive
# bounded value); certificate operations get a longer explicit floor.
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 3600
CERT_TIMEOUT_SECONDS = 120.0
# Issue #8: token cache timing. NPM tokens are JWTs; when an ``exp`` claim is
# present it drives cache expiry (minus a refresh margin so tokens are renewed
# shortly BEFORE expiry). Absent/invalid exp falls back to the bounded TTL.
TOKEN_TTL_SECONDS = 10 * 60
TOKEN_REFRESH_MARGIN_SECONDS = 30
MIN_API_KEY_LENGTH = 32
# Issue #6: bounded HTTP request body size (documented 4 MiB default),
# enforced for Content-Length AND chunked bodies before parsing.
DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_BODY_BYTES_LIMIT = 64 * 1024 * 1024
# Issue #2: central recursive redaction of known secret fields in upstream
# response data and error previews (logs never carry them either).
REDACTED = "***"
_SECRET_KEY_EXACT = frozenset(
    {
        "password",
        "secret",
        "token",
        "private_key",
        "certificate_key",
        "dns_provider_credentials",
        "api_key",
        "passphrase",
        "auth_secret",
    }
)
_SECRET_KEY_SUFFIXES = ("_secret", "_token", "_password", "_credentials", "_key")
# Naming-convention cross-check for the TOOL_ANNOTATIONS read/write
# classification (asserted in the test suite); enforcement itself consults the
# catalogue snapshot (_WRITE_TOOLS), never these prefixes (issue #5).
WRITE_TOOL_PREFIXES = (
    "npm_create_",
    "npm_update_",
    "npm_delete_",
    "npm_enable_",
    "npm_disable_",
    "npm_renew_",
)

# Issue #1: the single explicit per-tool annotation catalogue. Consumed by
# BOTH typed registration (the @tool decorator passes it to mcp.tool /
# Tool.from_function) and meta mode (npm_discover returns it per tool).
#
# Hints: readOnlyHint drives NPM_READ_ONLY hiding/blocking (issue #5) through
# the import-time snapshot below; the remaining hints are advisory only, and
# MCP_TOOLS_ALLOW/DENY filter by name/glob pattern — never by hints.
#
# Classification rationale (audited against upstream backend source and a
# live NPM 2.17.1 instance):
# - reads/list/get/status: no configuration mutation (test-http only probes
#   domain reachability).
# - creates/updates/toggles/renewals: NOT idempotent without evidence — each
#   call writes a new record, replaces whole sets, re-issues a certificate, or
#   errors upstream when re-toggling the current state.
# - deletes/disables/updates: destructive — rows are removed and set-shaped
#   fields (locations, items, clients, roles, domain_names) replace wholesale.
# - openWorldHint: every NPM tool talks to a remote instance; npm_discover is
#   a pure local catalogue lookup (works without credentials).
_READ = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True}
_CREATE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}
_UPDATE = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}
_DELETE = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}
_ENABLE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}
_DISABLE = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}
_RENEW = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True}
_META_DISCOVER = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
# npm_call dispatches any catalogued tool at runtime, so it is conservatively
# marked non-read-only and potentially destructive (issue #1).
_META_CALL = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}

TOOL_ANNOTATIONS: dict[str, dict[str, bool]] = {
    "npm_config_status": _READ,
    "npm_auth_status": _READ,
    "npm_list_proxy_hosts": _READ,
    "npm_get_proxy_host": _READ,
    "npm_create_proxy_host": _CREATE,
    "npm_update_proxy_host": _UPDATE,
    "npm_delete_proxy_host": _DELETE,
    "npm_enable_proxy_host": _ENABLE,
    "npm_disable_proxy_host": _DISABLE,
    "npm_list_certificates": _READ,
    "npm_get_certificate": _READ,
    "npm_list_dns_providers": _READ,
    "npm_test_http_challenge": _READ,
    "npm_create_certificate": _CREATE,
    "npm_renew_certificate": _RENEW,
    "npm_delete_certificate": _DELETE,
    "npm_list_access_lists": _READ,
    "npm_get_access_list": _READ,
    "npm_create_access_list": _CREATE,
    "npm_update_access_list": _UPDATE,
    "npm_delete_access_list": _DELETE,
    "npm_get_hosts_report": _READ,
    "npm_list_redirection_hosts": _READ,
    "npm_get_redirection_host": _READ,
    "npm_create_redirection_host": _CREATE,
    "npm_update_redirection_host": _UPDATE,
    "npm_delete_redirection_host": _DELETE,
    "npm_enable_redirection_host": _ENABLE,
    "npm_disable_redirection_host": _DISABLE,
    "npm_list_dead_hosts": _READ,
    "npm_get_dead_host": _READ,
    "npm_create_dead_host": _CREATE,
    "npm_update_dead_host": _UPDATE,
    "npm_delete_dead_host": _DELETE,
    "npm_enable_dead_host": _ENABLE,
    "npm_disable_dead_host": _DISABLE,
    "npm_list_streams": _READ,
    "npm_get_stream": _READ,
    "npm_create_stream": _CREATE,
    "npm_update_stream": _UPDATE,
    "npm_delete_stream": _DELETE,
    "npm_enable_stream": _ENABLE,
    "npm_disable_stream": _DISABLE,
    "npm_get_audit_log": _READ,
    "npm_list_users": _READ,
    "npm_get_user": _READ,
    "npm_create_user": _CREATE,
    "npm_update_user": _UPDATE,
    "npm_delete_user": _DELETE,
    "npm_list_settings": _READ,
    "npm_get_setting": _READ,
    "npm_update_setting": _UPDATE,
    "npm_discover": _META_DISCOVER,
    "npm_call": _META_CALL,
}
USER_ROLES = {"admin", "user"}
SETTING_VALUES = {"congratulations", "404", "444", "redirect", "html"}


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


# The tool surface is decided at import time (the @tool decorators register
# eagerly), so MCP_META_TOOLS is read here. ~/.hermes/.env is loaded first so
# the flag may live there; load_dotenv(override=False) never clobbers real
# environment variables, and the later _config()/_main() loads stay idempotent.
load_dotenv(ENV_PATH, override=False)
_META_TOOLS = _env_flag("MCP_META_TOOLS")

_INSTRUCTIONS = (
    "Nginx Proxy Manager MCP server. Configure NPM_API_BASE_URL, NPM_API_EMAIL "
    "and NPM_API_PASSWORD in the environment (or ~/.hermes/.env). Transport is "
    "chosen by MCP_TRANSPORT (stdio default, http = streamable HTTP with "
    "API_ACCESS_TOKEN bearer auth). Bundled usage guidance ships as MCP "
    "resources: call resources/list, then read the relevant skill://<domain> "
    "resource (skill://index lists them all) before using tools in that domain."
)
if _META_TOOLS:
    _INSTRUCTIONS += (
        " Meta-tool mode is active (MCP_META_TOOLS=true): this server exposes "
        "npm_discover(query) and npm_call(tool, args) instead of the typed "
        "tools. Discover a tool's input schema with npm_discover, then run it "
        "with npm_call."
    )
try:
    mcp = MCPServer(APP_NAME, version=APP_VERSION, instructions=_INSTRUCTIONS)
except TypeError:  # mcp 1.x FastMCP has no version kwarg
    mcp = MCPServer(APP_NAME, instructions=_INSTRUCTIONS)

# Bundled skills are exposed as MCP resources (skill://<name>) so agents can
# discover and load domain guidance via resources/list + resources/read. The
# skills/ directory ships next to server.py in the Docker image (/app/skills)
# and in any git clone; if it is missing the server still runs and simply
# registers no resources.
SKILLS_DIR = Path(__file__).resolve().parent / "skills"


def _skill_description(path: Path) -> str:
    """Derive a resource description from the skill file's first heading."""
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                return stripped.lstrip("#").strip()
            if stripped:
                return stripped[:200]
    except OSError:
        pass
    return path.stem.replace("-", " ")


def _make_skill_reader(path: Path) -> Callable[[], str]:
    """Zero-parameter read handler for a static skill resource."""

    def _read() -> str:
        return path.read_text(encoding="utf-8")

    return _read


def _register_skill_resources() -> int:
    """Register every skills/*.md file as an MCP resource. Returns the count."""
    if not SKILLS_DIR.is_dir():
        print(
            f"[{APP_NAME} mcp] warning: skills directory not found at {SKILLS_DIR}; "
            "no skill resources registered.",
            file=sys.stderr,
        )
        return 0
    count = 0
    for path in sorted(SKILLS_DIR.glob("*.md")):
        if path.name == "README.md":
            uri, name = "skill://index", "index"
        else:
            uri, name = f"skill://{path.stem}", path.stem
        mcp.resource(
            uri,
            name=name,
            description=_skill_description(path),
            mime_type="text/markdown",
        )(_make_skill_reader(path))
        count += 1
    return count


_SKILL_RESOURCE_COUNT = _register_skill_resources()

_TOKEN: str | None = None
_TOKEN_EXPIRES_AT: float = 0.0
_ENV_LOADED = False
_CONFIG_CACHE: dict[str, str] | None = None
_CLIENT: httpx.Client | None = None
_CONFIG_LOCK = Lock()
_AUTH_LOCK = Lock()
_CLIENT_LOCK = Lock()
_READ_ONLY = False

P = ParamSpec("P")
R = TypeVar("R")
ForwardScheme = Literal["http", "https"]
ForwardSchemeAuto = Literal["auto", "http", "https"]
CertificateProvider = Literal["letsencrypt", "other"]
KeyType = Literal["rsa", "ecdsa"]
CertificateRef = int | Literal["new"]
SettingValue = Literal["congratulations", "404", "444", "redirect", "html"]
# Issue #9: per-endpoint expand relations audited against the upstream NPM
# backend (models allowGraph + routes) and verified live on NPM 2.17.1.
HostExpand = Literal["owner", "certificate"]
ProxyHostExpand = Literal["owner", "access_list", "certificate"]
CertificateExpand = Literal["owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"]
AccessListExpand = Literal["owner", "items", "clients"]
AccessListGetExpand = Literal["owner", "items", "clients", "proxy_hosts"]
UserExpand = Literal["permissions"]
AuditLogExpand = Literal["user"]


def _tool_error(message: str, **extra: Any) -> dict[str, Any]:
    payload = {
        "ok": False,
        "needs_configuration": False,
        "message": message,
    }
    payload.update(extra)
    return payload


def _tool_guard(func: Callable[P, R]) -> Callable[P, Any]:
    """Wrap a handler: read-only enforcement + structured error mapping.

    Sync handlers get the original wrapper; async handlers (npm_call) get an
    equivalent async wrapper. Error mapping order is unchanged: ValueError ->
    validation_error, httpx.HTTPError -> HTTP error, anything else -> generic.
    """

    def _blocked(name: str) -> dict[str, Any]:
        return _tool_error(
            f"Read-only mode (NPM_READ_ONLY=true): '{name}' is a write tool and was blocked.",
            error_type="read_only",
            tool=name,
        )

    def _map_error(exc: BaseException) -> dict[str, Any]:
        if isinstance(exc, ValueError):
            return _tool_error(str(exc), error_type="validation_error")
        if isinstance(exc, httpx.HTTPError):
            return _tool_error("HTTP client error talking to Nginx Proxy Manager.", error=str(exc))
        return _tool_error("Unexpected server error.", error=str(exc), error_type=type(exc).__name__)

    if inspect.iscoroutinefunction(func):

        @wraps(func)
        async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
            name = func.__name__
            if _READ_ONLY and _is_write_tool(name):
                return _blocked(name)
            try:
                return await func(*args, **kwargs)
            except Exception as exc:
                return _map_error(exc)

        return async_wrapper

    @wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
        name = func.__name__
        if _READ_ONLY and _is_write_tool(name):
            return _blocked(name)
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            return _map_error(exc)

    return wrapper


# Meta-tool mode catalogue: every typed handler is also recorded here as an
# SDK Tool object (name, description, generated input schema, pydantic argument
# validation), so npm_discover/npm_call can expose and dispatch the full typed
# surface without registering the typed tools themselves. Typed mode leaves
# this dict empty — the @tool decorators then register straight onto the
# server exactly as the old @mcp.tool decorators did.
_TOOL_REGISTRY: dict[str, dict[str, Any]] = {}

# Names excluded by MCP_TOOLS_ALLOW/MCP_TOOLS_DENY (filled by
# _apply_tool_policy at startup). In meta mode npm_discover hides them and
# npm_call rejects them with a tool_not_allowed error.
_POLICY_EXCLUDED: set[str] = set()

# The two meta-tool names: they stay registered under an allow list of
# catalogued names; only an explicit deny can exclude them.
_META_TOOL_NAMES = ("npm_discover", "npm_call")

# Issue #5: the centralized read/write classification. Single source of truth
# is the issue #1 TOOL_ANNOTATIONS catalogue (readOnlyHint), snapshotted at
# import time so a runtime catalogue edit cannot re-enable a blocked write.
# The meta-tools are dispatch surfaces, not writes: npm_discover is a pure
# catalogue lookup and npm_call stays callable in read-only mode because its
# guarded dispatch blocks write tools itself.
_WRITE_TOOLS = frozenset(
    name
    for name, hints in TOOL_ANNOTATIONS.items()
    if hints["readOnlyHint"] is False and name not in _META_TOOL_NAMES
)

# Names hidden by read-only filtering (a subset of _WRITE_TOOLS, filled by
# _apply_tool_policy when NPM_READ_ONLY=true). Hidden from tools/list and
# npm_discover; npm_call reports read_only before tool_not_allowed, matching
# the documented filter order (read-only BEFORE allow/deny).
_READ_ONLY_HIDDEN: set[str] = set()


def _is_write_tool(name: str) -> bool:
    """Central read/write classification (issue #5): TOOL_ANNOTATIONS snapshot."""
    return name in _WRITE_TOOLS


def _tool_annotations(name: str) -> ToolAnnotations:
    """Look up a tool's annotation hints in the issue #1 catalogue.

    Fails fast at import time if a registered tool has no catalogue entry,
    so annotations cannot silently drift from the tool surface.
    """

    entry = TOOL_ANNOTATIONS.get(name)
    if entry is None:
        sys.exit(f"[{APP_NAME} mcp] tool '{name}' is missing from TOOL_ANNOTATIONS (issue #1 catalogue).")
    return ToolAnnotations(**entry)


def tool(description: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Register an NPM handler, typed or meta.

    Typed mode (default): identical to ``@mcp.tool(description=...)`` applied
    to the guarded handler, plus its catalogue annotations. Meta mode:
    catalogue the handler for npm_discover/npm_call instead of exposing it on
    the server.
    """

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        guarded = _tool_guard(func)
        annotations = _tool_annotations(func.__name__)
        if not _META_TOOLS:
            return mcp.tool(description=description, annotations=annotations)(guarded)
        if Tool is None:
            sys.exit("MCP_META_TOOLS=true requires the mcp SDK Tool class (mcp 1.x or 2.x).")
        _TOOL_REGISTRY[func.__name__] = {
            "tool": Tool.from_function(
                func, name=func.__name__, description=description, annotations=annotations
            ),
            "fn": guarded,
        }
        return guarded

    return decorator


def _register_meta_tools() -> None:
    """Expose the collapsed two-tool meta surface (meta mode only)."""

    @mcp.tool(
        description=(
            "Search the NPM tool catalog by keyword. Returns matching tool names, "
            "descriptions, compact input schemas and annotation hints. Invoke a "
            "tool with npm_call(tool=<name>, args=<arguments>). Works without any "
            "NPM credentials configured (schema lookup only)."
        ),
        annotations=_tool_annotations("npm_discover"),
    )
    @_tool_guard
    def npm_discover(query: str) -> dict[str, Any]:
        needle = (query or "").strip().lower()
        matches: list[dict[str, Any]] = []
        for name in sorted(_TOOL_REGISTRY):
            if name in _POLICY_EXCLUDED or name in _READ_ONLY_HIDDEN:
                continue
            entry = _TOOL_REGISTRY[name]
            description = entry["tool"].description
            if needle and needle not in name.lower() and needle not in description.lower():
                continue
            annotations = entry["tool"].annotations
            matches.append(
                {
                    "name": name,
                    "description": description,
                    "input_schema": entry["tool"].parameters,
                    "annotations": (
                        annotations.model_dump(by_alias=True, exclude_none=True)
                        if annotations is not None
                        else None
                    ),
                }
            )
        return {
            "ok": True,
            "needs_configuration": False,
            "count": len(matches),
            "tools": matches,
            "hint": "Invoke with npm_call(tool=<name>, args={...}) using the tool's input_schema fields.",
        }

    @mcp.tool(
        description=(
            "Run a registered NPM tool by name. Args are validated against the "
            "tool's input schema (see npm_discover) before dispatch; unknown tool "
            "names return close matches."
        ),
        annotations=_tool_annotations("npm_call"),
    )
    @_tool_guard
    async def npm_call(tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        name = (tool or "").strip()
        entry = _TOOL_REGISTRY.get(name)
        if entry is None:
            close = difflib.get_close_matches(name, sorted(_TOOL_REGISTRY), n=5, cutoff=0.2)
            return _tool_error(
                f"Unknown tool '{name}'.",
                error_type="unknown_tool",
                close_matches=close,
                known_tool_count=len(_TOOL_REGISTRY),
            )
        if name in _READ_ONLY_HIDDEN:
            # Issue #5 filter order: read-only hiding precedes allow/deny, so
            # a write tool reports read_only even when the policy also excludes it.
            return _tool_error(
                f"Read-only mode (NPM_READ_ONLY=true): '{name}' is a write tool and was blocked.",
                error_type="read_only",
                tool=name,
            )
        if name in _POLICY_EXCLUDED:
            return _tool_error(
                f"Tool '{name}' is excluded by the current MCP_TOOLS_ALLOW/MCP_TOOLS_DENY policy.",
                error_type="tool_not_allowed",
                tool=name,
            )
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _tool_error(
                "args must be a JSON object mapping the tool's parameter names to values.",
                error_type="validation_error",
                tool=name,
            )
        sdk_tool = entry["tool"]
        try:
            validated = sdk_tool.fn_metadata.validate_arguments(dict(args))
        except ValidationError as exc:
            issues = [
                {
                    "field": ".".join(str(part) for part in issue.get("loc", ())),
                    "error": issue.get("msg"),
                    "type": issue.get("type"),
                }
                for issue in exc.errors()
            ]
            return _tool_error(
                f"Arguments failed validation for '{name}'.",
                error_type="validation_error",
                tool=name,
                issues=issues,
            )
        fn = entry["fn"]
        fn_metadata = sdk_tool.fn_metadata
        if hasattr(fn_metadata, "call_fn"):  # mcp >= 2.1
            return await fn_metadata.call_fn(fn, sdk_tool.is_async, validated, None)
        if hasattr(fn_metadata, "call_fn_with_arg_validation"):  # mcp 2.0.x
            return await fn_metadata.call_fn_with_arg_validation(
                fn, sdk_tool.is_async, validated, None, pre_validated=validated
            )
        return fn(**validated)

    print(
        f"[{APP_NAME} mcp] meta-tool mode active: exposing npm_discover + npm_call "
        f"only ({len(_TOOL_REGISTRY)} tools catalogued).",
        file=sys.stderr,
    )


def _csv_env(name: str) -> set[str] | None:
    raw = os.getenv(name)
    if raw is None:
        return None
    entries = {item.strip() for item in raw.split(",") if item.strip()}
    return entries or None


def _config() -> dict[str, str]:
    global _ENV_LOADED, _CONFIG_CACHE
    with _CONFIG_LOCK:
        if _CONFIG_CACHE is None:
            if not _ENV_LOADED:
                load_dotenv(ENV_PATH, override=False)
                _ENV_LOADED = True
            _CONFIG_CACHE = {
                "base_url": os.getenv("NPM_API_BASE_URL", "").strip().rstrip("/"),
                "email": os.getenv("NPM_API_EMAIL", "").strip(),
                "password": os.getenv("NPM_API_PASSWORD", "").strip(),
            }
        return dict(_CONFIG_CACHE)


def _missing_config(cfg: dict[str, str]) -> list[str]:
    missing: list[str] = []
    if not cfg["base_url"]:
        missing.append("NPM_API_BASE_URL")
    if not cfg["email"]:
        missing.append("NPM_API_EMAIL")
    if not cfg["password"]:
        missing.append("NPM_API_PASSWORD")
    return missing


def _needs_configuration(cfg: dict[str, str]) -> dict[str, Any]:
    return {
        "ok": False,
        "needs_configuration": True,
        "message": "Nginx Proxy Manager MCP tool needs configuration. Add the missing values to ~/.hermes/.env (or the container environment) and restart.",
        "missing": _missing_config(cfg),
        "example": {
            "NPM_API_BASE_URL": "https://npm.example.com",
            "NPM_API_EMAIL": "you@example.com",
            "NPM_API_PASSWORD": "your-password",
        },
    }


def _omit_none(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if value is not None}


def _with_default_advanced_config(payload: dict[str, Any], include_default_advanced_config: bool) -> dict[str, Any]:
    if include_default_advanced_config and "advanced_config" not in payload:
        payload["advanced_config"] = ""
    return payload


def _require_update_payload(payload: dict[str, Any], resource_name: str) -> dict[str, Any]:
    if not payload:
        raise ValueError(f"At least one {resource_name} field must be provided for update")
    return payload


def _clean_domain_names(domain_names: list[str] | None, *, required: bool = False) -> list[str] | None:
    if domain_names is None:
        if required:
            raise ValueError("domain_names is required")
        return None
    cleaned = [name.strip() for name in domain_names if isinstance(name, str) and name.strip()]
    if required and not cleaned:
        raise ValueError("domain_names must contain at least one non-empty domain")
    if domain_names is not None and not cleaned:
        raise ValueError("domain_names must contain at least one non-empty domain")
    return cleaned


def _validate_id(name: str, value: int | None) -> int | None:
    if value is None:
        return None
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _validate_cert_ref(name: str, value: CertificateRef | None) -> CertificateRef | None:
    if value is None:
        return None
    if value == "new":
        return "new"
    if isinstance(value, int) and value > 0:
        return value
    raise ValueError(f"{name} must be a positive integer or 'new'")


def _validate_port(value: int | None, name: str = "port") -> int | None:
    if value is None:
        return None
    if not 1 <= value <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535")
    return value


def _validate_http_code(value: int) -> int:
    if not 300 <= value <= 308:
        raise ValueError("forward_http_code must be between 300 and 308")
    return value


def _validate_expand(expand: str | list[str] | None, allowed: set[str]) -> str | None:
    """Normalize an expand argument into NPM's comma-encoded query value.

    Accepts a single relation (back-compat), a comma-separated string, or a
    list of relations. Every value is validated against ``allowed`` (upstream
    rejects unknown relations with a 500, so this is the real guard) and
    duplicates are removed preserving order. Returns None when nothing is
    requested.
    """

    if expand is None:
        return None
    if isinstance(expand, str):
        values = [part.strip() for part in expand.split(",")]
    elif isinstance(expand, (list, tuple)):
        values = [str(part).strip() for part in expand]
    else:
        raise ValueError("expand must be a string or a list of strings")
    cleaned: list[str] = []
    for value in values:
        if not value:
            continue
        if value not in allowed:
            raise ValueError(f"expand must be one of: {', '.join(sorted(allowed))}")
        if value not in cleaned:
            cleaned.append(value)
    return ",".join(cleaned) or None


def _expand_params(expand: str | list[str] | None, allowed: set[str]) -> dict[str, str] | None:
    validated = _validate_expand(expand, allowed)
    return {"expand": validated} if validated else None


def _validate_api_path(path: str) -> str:
    cleaned = path.strip()
    if not cleaned:
        raise ValueError("path is required")
    if "://" in cleaned:
        raise ValueError("path must be a relative API path, not a full URL")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


def _validate_user_id(value: str) -> str:
    cleaned = str(value).strip()
    if cleaned == "me":
        return cleaned
    if cleaned.isdigit() and int(cleaned) > 0:
        return cleaned
    raise ValueError("user_id must be 'me' or a positive integer ID")


def _build_certificate_payload(
    provider: CertificateProvider,
    domain_names: list[str] | None = None,
    nice_name: str | None = None,
    dns_challenge: bool | None = None,
    dns_provider: str | None = None,
    dns_provider_credentials: str | None = None,
    propagation_seconds: int | None = None,
    key_type: KeyType | None = None,
    certificate: str | None = None,
    certificate_key: str | None = None,
) -> dict[str, Any]:
    if provider == "letsencrypt":
        cleaned_domains = _clean_domain_names(domain_names, required=True)
        if certificate is not None or certificate_key is not None:
            raise ValueError("certificate and certificate_key are only valid for provider='other'")
    else:
        cleaned_domains = _clean_domain_names(domain_names, required=False)
        if certificate is None or certificate_key is None:
            raise ValueError("certificate and certificate_key are required for provider='other'")
        if any(
            value is not None
            for value in (dns_challenge, dns_provider, dns_provider_credentials, propagation_seconds)
        ):
            raise ValueError(
                "dns_challenge, dns_provider, dns_provider_credentials, and propagation_seconds are only valid for provider='letsencrypt'"
            )

    if propagation_seconds is not None and propagation_seconds < 0:
        raise ValueError("propagation_seconds must be zero or greater")

    meta = _omit_none(
        {
            "dns_challenge": dns_challenge,
            "dns_provider": dns_provider,
            "dns_provider_credentials": dns_provider_credentials,
            "propagation_seconds": propagation_seconds,
            "key_type": key_type,
            "certificate": certificate,
            "certificate_key": certificate_key,
        }
    )

    return _omit_none(
        {
            "provider": provider,
            "nice_name": nice_name.strip() if isinstance(nice_name, str) and nice_name.strip() else None,
            "domain_names": cleaned_domains,
            "meta": meta or None,
        }
    )


def _sanitize_access_list_items(items: list[dict[str, Any]] | None) -> list[dict[str, str]] | None:
    if items is None:
        return None

    sanitized: list[dict[str, str]] = []
    for item in items:
        username = item.get("username")
        password = item.get("password")
        if username is None or password is None:
            raise ValueError("Each access list item must include username and password")
        username_str = str(username).strip()
        password_str = str(password)
        if not username_str:
            raise ValueError("Access list usernames must not be blank")
        sanitized.append({"username": username_str, "password": password_str})
    return sanitized


def _sanitize_access_list_clients(clients: list[dict[str, Any]] | None) -> list[dict[str, str]] | None:
    if clients is None:
        return None

    sanitized: list[dict[str, str]] = []
    for client in clients:
        address = client.get("address")
        directive = client.get("directive")
        if address is None or directive is None:
            raise ValueError("Each access list client must include address and directive")
        address_str = str(address).strip()
        if not address_str:
            raise ValueError("Access list client address must not be blank")
        if directive not in {"allow", "deny"}:
            raise ValueError("Access list client directive must be 'allow' or 'deny'")
        sanitized.append({"address": address_str, "directive": directive})
    return sanitized


def _build_access_list_payload(
    name: str | None = None,
    satisfy_any: bool | None = None,
    pass_auth: bool | None = None,
    items: list[dict[str, Any]] | None = None,
    clients: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    cleaned_name = None
    if name is not None:
        cleaned_name = name.strip()
        if not cleaned_name:
            raise ValueError("name must not be blank")
    # NOTE: NPM only patches satisfy_any/pass_auth when name is present in the
    # same request; sending them alone is silently ignored upstream.
    return _omit_none(
        {
            "name": cleaned_name,
            "satisfy_any": satisfy_any,
            "pass_auth": pass_auth,
            "items": _sanitize_access_list_items(items),
            "clients": _sanitize_access_list_clients(clients),
        }
    )


def _build_proxy_host_payload(
    domain_names: list[str] | None = None,
    forward_scheme: ForwardScheme | None = None,
    forward_host: str | None = None,
    forward_port: int | None = None,
    access_list_id: int | None = None,
    certificate_id: CertificateRef | None = None,
    ssl_forced: bool | None = None,
    caching_enabled: bool | None = None,
    block_exploits: bool | None = None,
    allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    trust_forwarded_proto: bool | None = None,
    advanced_config: str | None = None,
    locations: list[dict[str, Any]] | None = None,
    include_default_advanced_config: bool = False,
) -> dict[str, Any]:
    cleaned_forward_host = None
    if forward_host is not None:
        cleaned_forward_host = forward_host.strip()
        if not cleaned_forward_host:
            raise ValueError("forward_host must not be blank")
    return _with_default_advanced_config(
        _omit_none(
            {
                "domain_names": _clean_domain_names(domain_names),
                "forward_scheme": forward_scheme,
                "forward_host": cleaned_forward_host,
                "forward_port": _validate_port(forward_port, "forward_port"),
                "access_list_id": _validate_id("access_list_id", access_list_id),
                "certificate_id": _validate_cert_ref("certificate_id", certificate_id),
                "ssl_forced": ssl_forced,
                "caching_enabled": caching_enabled,
                "block_exploits": block_exploits,
                "allow_websocket_upgrade": allow_websocket_upgrade,
                "http2_support": http2_support,
                "hsts_enabled": hsts_enabled,
                "hsts_subdomains": hsts_subdomains,
                "trust_forwarded_proto": trust_forwarded_proto,
                "advanced_config": advanced_config,
                "locations": locations,
            }
        ),
        include_default_advanced_config,
    )


def _build_redirection_host_payload(
    domain_names: list[str] | None = None,
    forward_scheme: ForwardSchemeAuto | None = None,
    forward_http_code: int | None = None,
    forward_domain_name: str | None = None,
    preserve_path: bool | None = None,
    certificate_id: CertificateRef | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    block_exploits: bool | None = None,
    advanced_config: str | None = None,
    include_default_advanced_config: bool = False,
) -> dict[str, Any]:
    cleaned_forward_domain_name = None
    if forward_domain_name is not None:
        cleaned_forward_domain_name = forward_domain_name.strip()
        if not cleaned_forward_domain_name:
            raise ValueError("forward_domain_name must not be blank")
    return _with_default_advanced_config(
        _omit_none(
            {
                "domain_names": _clean_domain_names(domain_names),
                "forward_scheme": forward_scheme,
                "forward_http_code": _validate_http_code(forward_http_code) if forward_http_code is not None else None,
                "forward_domain_name": cleaned_forward_domain_name,
                "preserve_path": preserve_path,
                "certificate_id": _validate_cert_ref("certificate_id", certificate_id),
                "ssl_forced": ssl_forced,
                "hsts_enabled": hsts_enabled,
                "hsts_subdomains": hsts_subdomains,
                "http2_support": http2_support,
                "block_exploits": block_exploits,
                "advanced_config": advanced_config,
            }
        ),
        include_default_advanced_config,
    )


def _build_dead_host_payload(
    domain_names: list[str] | None = None,
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    advanced_config: str | None = None,
    include_default_advanced_config: bool = False,
) -> dict[str, Any]:
    return _with_default_advanced_config(
        _omit_none(
            {
                "domain_names": _clean_domain_names(domain_names),
                "certificate_id": _validate_id("certificate_id", certificate_id),
                "ssl_forced": ssl_forced,
                "hsts_enabled": hsts_enabled,
                "hsts_subdomains": hsts_subdomains,
                "http2_support": http2_support,
                "advanced_config": advanced_config,
            }
        ),
        include_default_advanced_config,
    )


def _build_stream_payload(
    incoming_port: int | None = None,
    forwarding_host: str | None = None,
    forwarding_port: int | None = None,
    tcp_forwarding: bool | None = None,
    udp_forwarding: bool | None = None,
    certificate_id: int | None = None,
    meta: dict[str, Any] | None = None,
    domain_names: list[str] | None = None,
) -> dict[str, Any]:
    cleaned_forwarding_host = None
    if forwarding_host is not None:
        cleaned_forwarding_host = forwarding_host.strip()
        if not cleaned_forwarding_host:
            raise ValueError("forwarding_host must not be blank")
    return _omit_none(
        {
            "incoming_port": _validate_port(incoming_port, "incoming_port"),
            "forwarding_host": cleaned_forwarding_host,
            "forwarding_port": _validate_port(forwarding_port, "forwarding_port"),
            "tcp_forwarding": tcp_forwarding,
            "udp_forwarding": udp_forwarding,
            "certificate_id": _validate_id("certificate_id", certificate_id),
            "meta": meta,
            "domain_names": _clean_domain_names(domain_names),
        }
    )


def _build_user_payload(
    name: str | None = None,
    nickname: str | None = None,
    email: str | None = None,
    roles: list[str] | None = None,
    is_disabled: bool | None = None,
    auth_secret: str | None = None,
    *,
    require_core: bool = False,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for label, value in (("name", name), ("nickname", nickname), ("email", email)):
        if value is None:
            if require_core:
                raise ValueError(f"{label} is required")
            continue
        cleaned = str(value).strip()
        if not cleaned:
            raise ValueError(f"{label} must not be blank")
        payload[label] = cleaned
    if roles is not None:
        cleaned_roles = [str(role).strip() for role in roles if str(role).strip()]
        if not cleaned_roles:
            raise ValueError("roles must not be empty when provided")
        invalid = [role for role in cleaned_roles if role not in USER_ROLES]
        if invalid:
            raise ValueError(f"roles must be from {', '.join(sorted(USER_ROLES))}; invalid: {', '.join(invalid)}")
        payload["roles"] = cleaned_roles
    if is_disabled is not None:
        payload["is_disabled"] = is_disabled
    if auth_secret is not None:
        payload["auth"] = {"type": "password", "secret": auth_secret}
    return payload


def _build_setting_payload(
    value: SettingValue | None = None,
    redirect_domain: str | None = None,
    html: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if value is not None:
        if value not in SETTING_VALUES:
            raise ValueError(f"value must be one of: {', '.join(sorted(SETTING_VALUES))}")
        payload["value"] = value
    meta: dict[str, Any] = {}
    if redirect_domain is not None:
        cleaned = redirect_domain.strip()
        if not cleaned:
            raise ValueError("redirect_domain must not be blank")
        meta["redirect"] = cleaned
    if html is not None:
        meta["html"] = html
    if meta:
        payload["meta"] = meta
    return payload


def _api_url(cfg: dict[str, str], path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return f"{cfg['base_url']}/api{path}"


def _is_secret_key(key: str) -> bool:
    """Issue #2: known-secret field classification (case-insensitive)."""
    lowered = str(key).lower()
    return lowered in _SECRET_KEY_EXACT or lowered.endswith(_SECRET_KEY_SUFFIXES)


def _redact(value: Any) -> Any:
    """Issue #2: central recursive redaction of secret-bearing fields.

    Replaces values of known secret fields with ``REDACTED`` at any nesting
    depth (objects and arrays); every other value — ids, names, domains,
    statuses, error messages — is preserved as a non-sensitive diagnostic.
    """
    if isinstance(value, dict):
        return {
            key: (REDACTED if _is_secret_key(key) else _redact(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _redact_preview(text: str, limit: int = 2000) -> str:
    """Issue #2: redact an upstream text preview (JSON-aware), then truncate."""
    truncated = text[:limit]
    try:
        parsed = json.loads(truncated)
    except ValueError:
        return truncated
    return json.dumps(_redact(parsed))


def _api_timeout() -> float:
    """Issue #8: NPM_API_TIMEOUT_SECONDS — validated positive bounded value."""
    raw = (os.getenv("NPM_API_TIMEOUT_SECONDS") or "").strip()
    if not raw:
        return DEFAULT_TIMEOUT
    try:
        value = int(raw)
    except ValueError:
        sys.exit(
            f"[{APP_NAME} mcp] NPM_API_TIMEOUT_SECONDS must be a positive integer "
            f"number of seconds (got '{raw}')."
        )
    if not MIN_TIMEOUT_SECONDS <= value <= MAX_TIMEOUT_SECONDS:
        sys.exit(
            f"[{APP_NAME} mcp] NPM_API_TIMEOUT_SECONDS must be between "
            f"{MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds (got {value})."
        )
    return float(value)


def _cert_request_timeout() -> float:
    """Issue #8: explicit longer floor for certificate operations (DNS
    challenges and issuances can outlive the default request timeout)."""
    return max(_api_timeout(), CERT_TIMEOUT_SECONDS)


def _get_client() -> httpx.Client:
    global _CLIENT
    with _CLIENT_LOCK:
        if _CLIENT is None:
            verify = not (os.getenv("NPM_API_VERIFY_SSL", "").strip().lower() in {"0", "false", "no", "off"})
            _CLIENT = httpx.Client(timeout=_api_timeout(), verify=verify)
        return _CLIENT


def _close_client() -> None:
    global _CLIENT
    with _CLIENT_LOCK:
        if _CLIENT is not None:
            _CLIENT.close()
            _CLIENT = None


atexit.register(_close_client)


def _safe_response_payload(response: httpx.Response) -> Any:
    if not response.content:
        return None
    content_type = response.headers.get("content-type", "").lower()
    if "json" in content_type:
        try:
            return _redact(response.json())
        except ValueError:
            return {
                "raw_text": _redact_preview(response.text, 2000),
                "content_type": content_type,
                "invalid_json": True,
            }
    return {"raw_text": _redact_preview(response.text, 2000), "content_type": content_type or None}


def _token_expiry_epoch(token: str) -> float | None:
    """Issue #8: decode the JWT ``exp`` claim for CACHE TIMING only.

    Never an authentication decision — a malformed/absent claim simply falls
    back to the bounded TTL. Returns the absolute expiry epoch or None.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload = parts[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        exp = claims.get("exp") if isinstance(claims, dict) else None
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return None
        return float(exp)
    except (ValueError, TypeError, UnicodeDecodeError):
        return None


def _authenticate(force: bool = False) -> dict[str, Any]:
    global _TOKEN, _TOKEN_EXPIRES_AT
    cfg = _config()
    if _missing_config(cfg):
        return _needs_configuration(cfg)

    with _AUTH_LOCK:
        now = time.time()
        if not force and _TOKEN and now < _TOKEN_EXPIRES_AT:
            return {
                "ok": True,
                "needs_configuration": False,
                "authenticated": True,
                "token_cached": True,
                "expires_at_epoch": _TOKEN_EXPIRES_AT,
                "token": _TOKEN,
            }

        try:
            response = _get_client().post(
                _api_url(cfg, "/tokens"),
                json={"identity": cfg["email"], "secret": cfg["password"]},
            )
            response.raise_for_status()
            # Issue #2: the payload is redacted for shape/diagnostic checks,
            # but the token itself is read from the RAW response (redaction
            # masks secret-bearing fields, including this one).
            raw_payload = None
            try:
                raw_payload = response.json()
            except ValueError:
                raw_payload = None
            data = _redact(raw_payload) if raw_payload is not None else _safe_response_payload(response)
            if not isinstance(data, dict):
                _TOKEN = None
                _TOKEN_EXPIRES_AT = 0.0
                return _tool_error(
                    "Authenticated to Nginx Proxy Manager but received an unexpected authentication response.",
                    path="/tokens",
                    auth_response_type=type(data).__name__,
                )
            token = raw_payload.get("token") if isinstance(raw_payload, dict) else None
            if not token:
                _TOKEN = None
                _TOKEN_EXPIRES_AT = 0.0
                if data.get("requires_2fa"):
                    message = (
                        "Authenticated to Nginx Proxy Manager but the account has 2FA enabled; "
                        "a token requires completing POST /tokens/2fa with a TOTP code, which "
                        "this server cannot do automatically. Use an account without 2FA, or "
                        "disable 2FA for it."
                    )
                else:
                    message = "Authenticated to Nginx Proxy Manager but no token was returned."
                return _tool_error(message, auth_response_keys=sorted(data.keys()))
            _TOKEN = str(token)
            # Issue #8: respect the token's own expiry for cache timing, with a
            # refresh margin so the next login happens shortly BEFORE expiry.
            # Absent/invalid exp falls back to the bounded TTL.
            exp = _token_expiry_epoch(_TOKEN)
            _TOKEN_EXPIRES_AT = (
                exp - TOKEN_REFRESH_MARGIN_SECONDS if exp is not None else time.time() + TOKEN_TTL_SECONDS
            )
            return {
                "ok": True,
                "needs_configuration": False,
                "authenticated": True,
                "token_cached": False,
                "expires_at_epoch": _TOKEN_EXPIRES_AT,
                "token": _TOKEN,
            }
        except httpx.HTTPStatusError as exc:
            _TOKEN = None
            _TOKEN_EXPIRES_AT = 0.0
            body = _redact_preview(exc.response.text, 1000)
            message = "Nginx Proxy Manager rejected the configured credentials."
            if exc.response.status_code not in (401, 403):
                message = "Nginx Proxy Manager authentication request failed."
            return _tool_error(
                message,
                status_code=exc.response.status_code,
                path="/tokens",
                response_preview=body,
            )
        except Exception as exc:
            _TOKEN = None
            _TOKEN_EXPIRES_AT = 0.0
            return _tool_error(
                "Unexpected error during Nginx Proxy Manager authentication.",
                path="/tokens",
                error=str(exc),
            )


def _request(
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    retry_auth: bool = True,
    request_timeout: float | None = None,
) -> dict[str, Any]:
    cfg = _config()
    attempts = 2 if retry_auth else 1
    clean_path = _validate_api_path(path)

    try:
        client = _get_client()
        for attempt in range(attempts):
            auth = _authenticate(force=attempt > 0)
            if not auth.get("ok"):
                return auth

            kwargs: dict[str, Any] = {"headers": {"Authorization": f"Bearer {auth['token']}"}}
            if params is not None:
                kwargs["params"] = params
            if json_body is not None:
                kwargs["json"] = json_body
            if request_timeout is not None:
                kwargs["timeout"] = request_timeout
            response = client.request(method, _api_url(cfg, clean_path), **kwargs)
            if response.status_code in (401, 403) and attempt + 1 < attempts:
                continue

            response.raise_for_status()
            data = _safe_response_payload(response)
            return {
                "ok": True,
                "needs_configuration": False,
                "status_code": response.status_code,
                "path": clean_path,
                "data": data,
            }
    except httpx.HTTPStatusError as exc:
        body = _redact_preview(exc.response.text, 2000)
        return _tool_error(
            "Nginx Proxy Manager API request failed.",
            status_code=exc.response.status_code,
            path=clean_path,
            response_preview=body,
        )
    except Exception as exc:
        return _tool_error(
            "Unexpected error talking to Nginx Proxy Manager.",
            path=clean_path,
            error=str(exc),
        )

    return _tool_error("Nginx Proxy Manager API request failed.", path=clean_path)


def _list(path: str, expand: str | list[str] | None = None, *, allowed_expand: set[str] | None = None) -> dict[str, Any]:
    params = _expand_params(expand, allowed_expand) if allowed_expand else None
    return _request("GET", path, params=params)


def _delete(path: str, item_id: int) -> dict[str, Any]:
    return _request("DELETE", f"{path}/{_validate_id('id', item_id)}")


def _toggle(path: str, item_id: int, action: str) -> dict[str, Any]:
    return _request("POST", f"{path}/{_validate_id('id', item_id)}/{action}")


@tool(description="Check whether the Nginx Proxy Manager MCP server is configured and can authenticate using ~/.hermes/.env.")
@_tool_guard
def npm_config_status() -> dict[str, Any]:
    cfg = _config()
    auth = _authenticate(force=True)
    if not auth.get("ok"):
        return auth
    return {
        "ok": True,
        "needs_configuration": False,
        "message": "Nginx Proxy Manager API is configured and authentication worked.",
        "base_url": cfg["base_url"],
        "auth_status": {
            "authenticated": True,
            "expires_at_epoch": auth.get("expires_at_epoch"),
        },
    }


@tool(description="Check current authentication status for the configured Nginx Proxy Manager credentials.")
@_tool_guard
def npm_auth_status() -> dict[str, Any]:
    cfg = _config()
    if _missing_config(cfg):
        return _needs_configuration(cfg)
    return {
        "ok": True,
        "needs_configuration": False,
        "authenticated": bool(_TOKEN and time.time() < _TOKEN_EXPIRES_AT),
        "expires_at_epoch": _TOKEN_EXPIRES_AT or None,
        "base_url": cfg["base_url"],
        "email": cfg["email"],
    }


@tool(description="List all proxy hosts. expand accepts one relation or a list: owner, access_list, certificate.")
@_tool_guard
def npm_list_proxy_hosts(
    expand: ProxyHostExpand | list[ProxyHostExpand] | None = None,
) -> dict[str, Any]:
    return _list("/nginx/proxy-hosts", expand, allowed_expand={"owner", "access_list", "certificate"})


@tool(description="Get a specific proxy host by ID. expand accepts one relation or a list: owner, access_list, certificate.")
@_tool_guard
def npm_get_proxy_host(
    id: int,
    expand: ProxyHostExpand | list[ProxyHostExpand] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    return _request("GET", f"/nginx/proxy-hosts/{id}", params=_expand_params(expand, {"owner", "access_list", "certificate"}))


@tool(description="Create a new proxy host with explicit proxy-host fields only. certificate_id accepts 'new' to have NPM issue a quick Let's Encrypt certificate inline.")
@_tool_guard
def npm_create_proxy_host(
    domain_names: list[str],
    forward_scheme: ForwardScheme,
    forward_host: str,
    forward_port: int,
    access_list_id: int | None = None,
    certificate_id: CertificateRef | None = None,
    ssl_forced: bool | None = None,
    caching_enabled: bool | None = None,
    block_exploits: bool | None = None,
    allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    trust_forwarded_proto: bool | None = None,
    advanced_config: str | None = None,
    locations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payload = _build_proxy_host_payload(
        domain_names=_clean_domain_names(domain_names, required=True),
        forward_scheme=forward_scheme,
        forward_host=forward_host,
        forward_port=forward_port,
        access_list_id=access_list_id,
        certificate_id=certificate_id,
        ssl_forced=ssl_forced,
        caching_enabled=caching_enabled,
        block_exploits=block_exploits,
        allow_websocket_upgrade=allow_websocket_upgrade,
        http2_support=http2_support,
        hsts_enabled=hsts_enabled,
        hsts_subdomains=hsts_subdomains,
        trust_forwarded_proto=trust_forwarded_proto,
        advanced_config=advanced_config,
        locations=locations,
        include_default_advanced_config=True,
    )
    return _request("POST", "/nginx/proxy-hosts", json_body=payload)


@tool(description="Update an existing proxy host by ID with explicit proxy-host fields only. Unspecified fields are preserved (locations replaces the whole set).")
@_tool_guard
def npm_update_proxy_host(
    id: int,
    domain_names: list[str] | None = None,
    forward_scheme: ForwardScheme | None = None,
    forward_host: str | None = None,
    forward_port: int | None = None,
    access_list_id: int | None = None,
    certificate_id: CertificateRef | None = None,
    ssl_forced: bool | None = None,
    caching_enabled: bool | None = None,
    block_exploits: bool | None = None,
    allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    trust_forwarded_proto: bool | None = None,
    advanced_config: str | None = None,
    locations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    payload = _require_update_payload(
        _build_proxy_host_payload(
            domain_names=domain_names,
            forward_scheme=forward_scheme,
            forward_host=forward_host,
            forward_port=forward_port,
            access_list_id=access_list_id,
            certificate_id=certificate_id,
            ssl_forced=ssl_forced,
            caching_enabled=caching_enabled,
            block_exploits=block_exploits,
            allow_websocket_upgrade=allow_websocket_upgrade,
            http2_support=http2_support,
            hsts_enabled=hsts_enabled,
            hsts_subdomains=hsts_subdomains,
            trust_forwarded_proto=trust_forwarded_proto,
            advanced_config=advanced_config,
            locations=locations,
        ),
        "proxy host",
    )
    return _request("PUT", f"/nginx/proxy-hosts/{id}", json_body=payload)


@tool(description="Delete a proxy host by ID.")
@_tool_guard
def npm_delete_proxy_host(id: int) -> dict[str, Any]:
    return _delete("/nginx/proxy-hosts", id)


@tool(description="Enable a proxy host by ID. Not idempotent: enabling an already-enabled host errors upstream.")
@_tool_guard
def npm_enable_proxy_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/proxy-hosts", id, "enable")


@tool(description="Disable a proxy host by ID. Not idempotent: disabling an already-disabled host errors upstream.")
@_tool_guard
def npm_disable_proxy_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/proxy-hosts", id, "disable")


@tool(
    description=(
        "List SSL certificates. expand accepts one relation or a list: owner, "
        "proxy_hosts, redirection_hosts, dead_hosts, streams."
    )
)
@_tool_guard
def npm_list_certificates(
    expand: CertificateExpand | list[CertificateExpand] | None = None,
) -> dict[str, Any]:
    return _list(
        "/nginx/certificates",
        expand,
        allowed_expand={"owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"},
    )


@tool(
    description=(
        "Get a specific SSL certificate by ID. expand accepts one relation or a "
        "list: owner, proxy_hosts, redirection_hosts, dead_hosts, streams."
    )
)
@_tool_guard
def npm_get_certificate(
    id: int,
    expand: CertificateExpand | list[CertificateExpand] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    return _request(
        "GET",
        f"/nginx/certificates/{id}",
        params=_expand_params(
            expand, {"owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"}
        ),
    )


@tool(description="List DNS providers available for Let's Encrypt DNS challenges, with their required credential fields.")
@_tool_guard
def npm_list_dns_providers() -> dict[str, Any]:
    return _request("GET", "/nginx/certificates/dns-providers")


@tool(description="Test HTTP (ACME) challenge reachability for the given domains. Read-only check; changes nothing.")
@_tool_guard
def npm_test_http_challenge(domains: list[str]) -> dict[str, Any]:
    payload = {"domains": _clean_domain_names(domains, required=True)}
    return _request("POST", "/nginx/certificates/test-http", json_body=payload)


@tool(description="Create a new certificate with explicit certificate fields only.")
@_tool_guard
def npm_create_certificate(
    provider: CertificateProvider,
    domain_names: list[str] | None = None,
    nice_name: str | None = None,
    dns_challenge: bool | None = None,
    dns_provider: str | None = None,
    dns_provider_credentials: str | None = None,
    propagation_seconds: int | None = None,
    key_type: KeyType | None = None,
    certificate: str | None = None,
    certificate_key: str | None = None,
) -> dict[str, Any]:
    payload = _build_certificate_payload(
        provider=provider,
        domain_names=domain_names,
        nice_name=nice_name,
        dns_challenge=dns_challenge,
        dns_provider=dns_provider,
        dns_provider_credentials=dns_provider_credentials,
        propagation_seconds=propagation_seconds,
        key_type=key_type,
        certificate=certificate,
        certificate_key=certificate_key,
    )
    return _request("POST", "/nginx/certificates", json_body=payload, request_timeout=_cert_request_timeout())


@tool(description="Renew a certificate by ID.")
@_tool_guard
def npm_renew_certificate(id: int) -> dict[str, Any]:
    _validate_id("id", id)
    return _request("POST", f"/nginx/certificates/{id}/renew", request_timeout=_cert_request_timeout())


@tool(description="Delete a certificate by ID.")
@_tool_guard
def npm_delete_certificate(id: int) -> dict[str, Any]:
    return _delete("/nginx/certificates", id)


@tool(
    description=(
        "List access lists. expand accepts one relation or a list: owner, items, "
        "clients. Every row includes proxy_host_count."
    )
)
@_tool_guard
def npm_list_access_lists(
    expand: AccessListExpand | list[AccessListExpand] | None = None,
) -> dict[str, Any]:
    return _list("/nginx/access-lists", expand, allowed_expand={"owner", "items", "clients"})


@tool(
    description=(
        "Get a specific access list by ID. expand accepts one relation or a list: "
        "owner, items, clients, proxy_hosts."
    )
)
@_tool_guard
def npm_get_access_list(
    id: int,
    expand: AccessListGetExpand | list[AccessListGetExpand] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    return _request(
        "GET",
        f"/nginx/access-lists/{id}",
        params=_expand_params(expand, {"owner", "items", "clients", "proxy_hosts"}),
    )


@tool(description="Create a new access list with explicit access-list fields only.")
@_tool_guard
def npm_create_access_list(
    name: str,
    satisfy_any: bool | None = None,
    pass_auth: bool | None = None,
    items: list[dict[str, Any]] | None = None,
    clients: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payload = _build_access_list_payload(
        name=name,
        satisfy_any=satisfy_any,
        pass_auth=pass_auth,
        items=items,
        clients=clients,
    )
    return _request("POST", "/nginx/access-lists", json_body=payload)


@tool(description="Update an access list by ID with explicit access-list fields only. items/clients replace the whole set; satisfy_any/pass_auth only apply when name is present in the same request.")
@_tool_guard
def npm_update_access_list(
    id: int,
    name: str | None = None,
    satisfy_any: bool | None = None,
    pass_auth: bool | None = None,
    items: list[dict[str, Any]] | None = None,
    clients: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    payload = _require_update_payload(
        _build_access_list_payload(
            name=name,
            satisfy_any=satisfy_any,
            pass_auth=pass_auth,
            items=items,
            clients=clients,
        ),
        "access list",
    )
    return _request("PUT", f"/nginx/access-lists/{id}", json_body=payload)


@tool(description="Delete an access list by ID.")
@_tool_guard
def npm_delete_access_list(id: int) -> dict[str, Any]:
    return _delete("/nginx/access-lists", id)


@tool(description="Get the hosts statistics report.")
@_tool_guard
def npm_get_hosts_report() -> dict[str, Any]:
    return _request("GET", "/reports/hosts")


@tool(description="List all redirection hosts. expand accepts one relation or a list: owner, certificate.")
@_tool_guard
def npm_list_redirection_hosts(
    expand: HostExpand | list[HostExpand] | None = None,
) -> dict[str, Any]:
    return _list("/nginx/redirection-hosts", expand, allowed_expand={"owner", "certificate"})


@tool(description="Get a specific redirection host by ID. expand accepts one relation or a list: owner, certificate.")
@_tool_guard
def npm_get_redirection_host(
    id: int,
    expand: HostExpand | list[HostExpand] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    return _request(
        "GET", f"/nginx/redirection-hosts/{id}", params=_expand_params(expand, {"owner", "certificate"})
    )


@tool(description="Create a new redirection host. forward_scheme, forward_http_code and forward_domain_name are required by the NPM API.")
@_tool_guard
def npm_create_redirection_host(
    domain_names: list[str],
    forward_scheme: ForwardSchemeAuto,
    forward_http_code: int,
    forward_domain_name: str,
    preserve_path: bool | None = None,
    certificate_id: CertificateRef | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    block_exploits: bool | None = None,
    advanced_config: str | None = None,
) -> dict[str, Any]:
    payload = _build_redirection_host_payload(
        domain_names=_clean_domain_names(domain_names, required=True),
        forward_scheme=forward_scheme,
        forward_http_code=forward_http_code,
        forward_domain_name=forward_domain_name,
        preserve_path=preserve_path,
        certificate_id=certificate_id,
        ssl_forced=ssl_forced,
        hsts_enabled=hsts_enabled,
        hsts_subdomains=hsts_subdomains,
        http2_support=http2_support,
        block_exploits=block_exploits,
        advanced_config=advanced_config,
        include_default_advanced_config=True,
    )
    return _request("POST", "/nginx/redirection-hosts", json_body=payload)


@tool(description="Update an existing redirection host by ID with explicit fields only. Unspecified fields are preserved.")
@_tool_guard
def npm_update_redirection_host(
    id: int,
    domain_names: list[str] | None = None,
    forward_scheme: ForwardSchemeAuto | None = None,
    forward_http_code: int | None = None,
    forward_domain_name: str | None = None,
    preserve_path: bool | None = None,
    certificate_id: CertificateRef | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    block_exploits: bool | None = None,
    advanced_config: str | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    payload = _require_update_payload(
        _build_redirection_host_payload(
            domain_names=domain_names,
            forward_scheme=forward_scheme,
            forward_http_code=forward_http_code,
            forward_domain_name=forward_domain_name,
            preserve_path=preserve_path,
            certificate_id=certificate_id,
            ssl_forced=ssl_forced,
            hsts_enabled=hsts_enabled,
            hsts_subdomains=hsts_subdomains,
            http2_support=http2_support,
            block_exploits=block_exploits,
            advanced_config=advanced_config,
        ),
        "redirection host",
    )
    return _request("PUT", f"/nginx/redirection-hosts/{id}", json_body=payload)


@tool(description="Delete a redirection host by ID.")
@_tool_guard
def npm_delete_redirection_host(id: int) -> dict[str, Any]:
    return _delete("/nginx/redirection-hosts", id)


@tool(description="Enable a redirection host by ID. Not idempotent.")
@_tool_guard
def npm_enable_redirection_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/redirection-hosts", id, "enable")


@tool(description="Disable a redirection host by ID. Not idempotent.")
@_tool_guard
def npm_disable_redirection_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/redirection-hosts", id, "disable")


@tool(description="List all 404/dead hosts. expand accepts one relation or a list: owner, certificate.")
@_tool_guard
def npm_list_dead_hosts(
    expand: HostExpand | list[HostExpand] | None = None,
) -> dict[str, Any]:
    return _list("/nginx/dead-hosts", expand, allowed_expand={"owner", "certificate"})


@tool(description="Get a specific 404/dead host by ID. expand accepts one relation or a list: owner, certificate.")
@_tool_guard
def npm_get_dead_host(
    id: int,
    expand: HostExpand | list[HostExpand] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    return _request("GET", f"/nginx/dead-hosts/{id}", params=_expand_params(expand, {"owner", "certificate"}))


@tool(description="Create a new 404/dead host with explicit dead-host fields only.")
@_tool_guard
def npm_create_dead_host(
    domain_names: list[str],
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    advanced_config: str | None = None,
) -> dict[str, Any]:
    payload = _build_dead_host_payload(
        domain_names=_clean_domain_names(domain_names, required=True),
        certificate_id=certificate_id,
        ssl_forced=ssl_forced,
        hsts_enabled=hsts_enabled,
        hsts_subdomains=hsts_subdomains,
        http2_support=http2_support,
        advanced_config=advanced_config,
        include_default_advanced_config=True,
    )
    return _request("POST", "/nginx/dead-hosts", json_body=payload)


@tool(description="Update an existing 404/dead host by ID with explicit dead-host fields only. Unspecified fields are preserved.")
@_tool_guard
def npm_update_dead_host(
    id: int,
    domain_names: list[str] | None = None,
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    advanced_config: str | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    payload = _require_update_payload(
        _build_dead_host_payload(
            domain_names=domain_names,
            certificate_id=certificate_id,
            ssl_forced=ssl_forced,
            hsts_enabled=hsts_enabled,
            hsts_subdomains=hsts_subdomains,
            http2_support=http2_support,
            advanced_config=advanced_config,
        ),
        "dead host",
    )
    return _request("PUT", f"/nginx/dead-hosts/{id}", json_body=payload)


@tool(description="Delete a 404/dead host by ID.")
@_tool_guard
def npm_delete_dead_host(id: int) -> dict[str, Any]:
    return _delete("/nginx/dead-hosts", id)


@tool(description="Enable a 404/dead host by ID. Not idempotent.")
@_tool_guard
def npm_enable_dead_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/dead-hosts", id, "enable")


@tool(description="Disable a 404/dead host by ID. Not idempotent.")
@_tool_guard
def npm_disable_dead_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/dead-hosts", id, "disable")


@tool(description="List TCP/UDP streams. expand accepts one relation or a list: owner, certificate.")
@_tool_guard
def npm_list_streams(
    expand: HostExpand | list[HostExpand] | None = None,
) -> dict[str, Any]:
    return _list("/nginx/streams", expand, allowed_expand={"owner", "certificate"})


@tool(description="Get a specific stream by ID. expand accepts one relation or a list: owner, certificate.")
@_tool_guard
def npm_get_stream(
    id: int,
    expand: HostExpand | list[HostExpand] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    return _request("GET", f"/nginx/streams/{id}", params=_expand_params(expand, {"owner", "certificate"}))


@tool(description="Create a TCP/UDP stream. incoming_port, forwarding_host and forwarding_port are required; tcp_forwarding defaults to true upstream.")
@_tool_guard
def npm_create_stream(
    incoming_port: int,
    forwarding_host: str,
    forwarding_port: int,
    tcp_forwarding: bool | None = None,
    udp_forwarding: bool | None = None,
    certificate_id: int | None = None,
    meta: dict[str, Any] | None = None,
    domain_names: list[str] | None = None,
) -> dict[str, Any]:
    payload = _build_stream_payload(
        incoming_port=incoming_port,
        forwarding_host=forwarding_host,
        forwarding_port=forwarding_port,
        tcp_forwarding=tcp_forwarding,
        udp_forwarding=udp_forwarding,
        certificate_id=certificate_id,
        meta=meta,
        domain_names=domain_names,
    )
    if "incoming_port" not in payload or "forwarding_host" not in payload or "forwarding_port" not in payload:
        raise ValueError("incoming_port, forwarding_host and forwarding_port are required")
    return _request("POST", "/nginx/streams", json_body=payload)


@tool(description="Update a stream by ID with explicit fields only. Unspecified fields are preserved.")
@_tool_guard
def npm_update_stream(
    id: int,
    incoming_port: int | None = None,
    forwarding_host: str | None = None,
    forwarding_port: int | None = None,
    tcp_forwarding: bool | None = None,
    udp_forwarding: bool | None = None,
    certificate_id: int | None = None,
    meta: dict[str, Any] | None = None,
    domain_names: list[str] | None = None,
) -> dict[str, Any]:
    _validate_id("id", id)
    payload = _require_update_payload(
        _build_stream_payload(
            incoming_port=incoming_port,
            forwarding_host=forwarding_host,
            forwarding_port=forwarding_port,
            tcp_forwarding=tcp_forwarding,
            udp_forwarding=udp_forwarding,
            certificate_id=certificate_id,
            meta=meta,
            domain_names=domain_names,
        ),
        "stream",
    )
    return _request("PUT", f"/nginx/streams/{id}", json_body=payload)


@tool(description="Delete a stream by ID.")
@_tool_guard
def npm_delete_stream(id: int) -> dict[str, Any]:
    return _delete("/nginx/streams", id)


@tool(description="Enable a stream by ID. Not idempotent.")
@_tool_guard
def npm_enable_stream(id: int) -> dict[str, Any]:
    return _toggle("/nginx/streams", id, "enable")


@tool(description="Disable a stream by ID. Not idempotent.")
@_tool_guard
def npm_disable_stream(id: int) -> dict[str, Any]:
    return _toggle("/nginx/streams", id, "disable")


@tool(
    description=(
        "Get the audit log. expand accepts one relation or a list: user. "
        "Optionally limit and offset the returned entries client-side."
    )
)
@_tool_guard
def npm_get_audit_log(
    limit: int = 100,
    offset: int = 0,
    expand: AuditLogExpand | list[AuditLogExpand] | None = None,
) -> dict[str, Any]:
    if limit < 0:
        raise ValueError("limit must be zero or greater")
    if offset < 0:
        raise ValueError("offset must be zero or greater")
    result = _request("GET", "/audit-log", params=_expand_params(expand, {"user"}))
    if not result.get("ok"):
        return result
    data = result.get("data")
    if isinstance(data, list):
        sliced = data[offset:offset + limit]
        result["data"] = sliced
        result["pagination"] = {"limit": limit, "offset": offset, "returned": len(sliced), "total": len(data)}
    return result


@tool(description="List NPM users. expand accepts one relation or a list: permissions.")
@_tool_guard
def npm_list_users(
    expand: UserExpand | list[UserExpand] | None = None,
) -> dict[str, Any]:
    return _list("/users", expand, allowed_expand={"permissions"})


@tool(description="Get an NPM user by ID. Pass 'me' for the authenticated user. expand accepts one relation or a list: permissions.")
@_tool_guard
def npm_get_user(
    user_id: str = "me",
    expand: UserExpand | list[UserExpand] | None = None,
) -> dict[str, Any]:
    return _request(
        "GET",
        f"/users/{_validate_user_id(user_id)}",
        params=_expand_params(expand, {"permissions"}),
    )


@tool(description="Create an NPM user. name, nickname and email are required; optionally roles, is_disabled, and an initial password via auth_secret (auth type 'password').")
@_tool_guard
def npm_create_user(
    name: str,
    nickname: str,
    email: str,
    roles: list[str] | None = None,
    is_disabled: bool | None = None,
    auth_secret: str | None = None,
) -> dict[str, Any]:
    payload = _build_user_payload(
        name=name,
        nickname=nickname,
        email=email,
        roles=roles,
        is_disabled=is_disabled,
        auth_secret=auth_secret,
        require_core=True,
    )
    return _request("POST", "/users", json_body=payload)


@tool(description="Update an NPM user by ID ('me' allowed) with explicit fields only: name, nickname, email, roles, is_disabled. Unspecified fields are preserved.")
@_tool_guard
def npm_update_user(
    user_id: str = "me",
    name: str | None = None,
    nickname: str | None = None,
    email: str | None = None,
    roles: list[str] | None = None,
    is_disabled: bool | None = None,
) -> dict[str, Any]:
    uid = _validate_user_id(user_id)
    payload = _require_update_payload(
        _build_user_payload(
            name=name, nickname=nickname, email=email, roles=roles, is_disabled=is_disabled
        ),
        "user",
    )
    return _request("PUT", f"/users/{uid}", json_body=payload)


@tool(description="Delete an NPM user by ID. Pass 'me' for the authenticated user.")
@_tool_guard
def npm_delete_user(user_id: str) -> dict[str, Any]:
    return _request("DELETE", f"/users/{_validate_user_id(user_id)}")


@tool(description="List global NPM settings. NPM mounts settings at the top-level /api/settings (not under /nginx); upstream exposes a single 'default-site' setting.")
@_tool_guard
def npm_list_settings() -> dict[str, Any]:
    return _request("GET", "/settings")


@tool(description="Get one global NPM setting by ID, e.g. 'default-site'.")
@_tool_guard
def npm_get_setting(id: str = "default-site") -> dict[str, Any]:
    cleaned = id.strip()
    if not cleaned:
        raise ValueError("id must not be blank")
    return _request("GET", f"/settings/{cleaned}")


@tool(description="Update a global setting (default 'default-site'). value: congratulations|404|444|redirect|html; redirect_domain for value=redirect; html for value=html. Unspecified fields are preserved.")
@_tool_guard
def npm_update_setting(
    id: str = "default-site",
    value: SettingValue | None = None,
    redirect_domain: str | None = None,
    html: str | None = None,
) -> dict[str, Any]:
    cleaned = id.strip()
    if not cleaned:
        raise ValueError("id must not be blank")
    payload = _require_update_payload(
        _build_setting_payload(value=value, redirect_domain=redirect_domain, html=html),
        "setting",
    )
    return _request("PUT", f"/settings/{cleaned}", json_body=payload)


if _META_TOOLS:
    _register_meta_tools()


def _pattern_matches(name: str, patterns: set[str]) -> bool:
    """Case-sensitive fnmatch glob match (issue #4).

    Plain names contain no glob metacharacters, so exact-match behaviour of
    existing configurations is unchanged; ``*`` (and ``?``/``[seq]``) extend
    selection to groups.
    """
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def _policy_excludes(name: str, allow: set[str] | None, deny: set[str] | None) -> bool:
    # Deny wins over allow — exactly or by glob (issue #4).
    if deny is not None and _pattern_matches(name, deny):
        return True
    if allow is not None and not _pattern_matches(name, allow) and name not in _META_TOOL_NAMES:
        return True
    return False


def _malformed_patterns(patterns: set[str]) -> list[str]:
    """Patterns with an unclosed ``[`` character class (issue #4 validation)."""
    malformed = []
    for pattern in sorted(patterns):
        for index, char in enumerate(pattern):
            if char == "[" and "]" not in pattern[index + 1:]:
                malformed.append(pattern)
                break
    return malformed


def _validate_policy(label: str, patterns: set[str] | None, known: set[str]) -> list[str]:
    """Issue #4 startup validation: malformed + unmatched policy patterns.

    A pattern is unmatched when it matches no name in the canonical catalogue
    (registered tools plus, in meta mode, the catalogued tool names) — a typo
    in a deny rule would otherwise fail open silently.
    """
    if not patterns:
        return []
    problems = [
        f"{label} pattern '{pattern}' is malformed (unclosed '[' character class)"
        for pattern in _malformed_patterns(patterns)
    ]
    problems += [
        f"{label} pattern '{pattern}' matches no catalogued tool"
        for pattern in sorted(patterns)
        if not any(fnmatch.fnmatchcase(name, pattern) for name in known)
    ]
    return problems


def _apply_tool_policy(allow: set[str] | None, deny: set[str] | None) -> None:
    # mcp SDK 2.0 internal registry; stable across 2.x.
    registry = mcp._tool_manager._tools
    names = set(registry)
    # Meta mode: catalogued names are policy-eligible too, so validation and
    # filtering consider them as known names. The policy is evaluated against
    # the canonical catalogue BEFORE any tool is advertised (issue #4).
    known = names | set(_TOOL_REGISTRY)
    problems = _validate_policy("MCP_TOOLS_ALLOW", allow, known) + _validate_policy(
        "MCP_TOOLS_DENY", deny, known
    )
    if problems:
        if _env_flag("MCP_TOOLS_POLICY_STRICT", default=True):
            sys.exit(
                f"[{APP_NAME} mcp] invalid tool policy: {'; '.join(problems)}. "
                "Fix the patterns (fnmatch globs; '*' is supported) or set "
                "MCP_TOOLS_POLICY_STRICT=false to warn instead of failing."
            )
        for problem in problems:
            print(f"[{APP_NAME} mcp] warning: {problem}", file=sys.stderr)
    # Issue #5: read-only filtering applies BEFORE wildcard allow/deny.
    read_only_hidden = _WRITE_TOOLS if _READ_ONLY else frozenset()
    hidden_read_only: list[str] = []
    hidden_policy: list[str] = []
    for name in sorted(names):
        if name in read_only_hidden:
            del registry[name]
            _READ_ONLY_HIDDEN.add(name)
            hidden_read_only.append(name)
        elif _policy_excludes(name, allow, deny):
            del registry[name]
            _POLICY_EXCLUDED.add(name)
            hidden_policy.append(name)
    for name in sorted(_TOOL_REGISTRY):
        if name in read_only_hidden:
            _READ_ONLY_HIDDEN.add(name)
            hidden_read_only.append(name)
        elif _policy_excludes(name, allow, deny):
            _POLICY_EXCLUDED.add(name)
            hidden_policy.append(name)
    if hidden_read_only:
        shown = ", ".join(hidden_read_only[:10]) + (" ..." if len(hidden_read_only) > 10 else "")
        print(
            f"[{APP_NAME} mcp] read-only mode: {len(hidden_read_only)} write tool(s) "
            f"hidden from discovery (TOOL_ANNOTATIONS classification): {shown}",
            file=sys.stderr,
        )
    if hidden_policy:
        shown = ", ".join(hidden_policy[:10]) + (" ..." if len(hidden_policy) > 10 else "")
        print(
            f"[{APP_NAME} mcp] tool policy active: {len(hidden_policy)} tool(s) hidden "
            f"by MCP_TOOLS_ALLOW/MCP_TOOLS_DENY: {shown}",
            file=sys.stderr,
        )


async def _send_json(send: Callable[[dict[str, Any]], Any], status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def _max_body_bytes() -> int:
    """Issue #6: MCP_HTTP_MAX_BODY_BYTES — validated positive bounded value."""
    raw = (os.getenv("MCP_HTTP_MAX_BODY_BYTES") or "").strip()
    if not raw:
        return DEFAULT_MAX_BODY_BYTES
    try:
        value = int(raw)
    except ValueError:
        sys.exit(
            f"[{APP_NAME} mcp] MCP_HTTP_MAX_BODY_BYTES must be a positive integer "
            f"number of bytes (got '{raw}')."
        )
    if not 0 < value <= MAX_BODY_BYTES_LIMIT:
        sys.exit(
            f"[{APP_NAME} mcp] MCP_HTTP_MAX_BODY_BYTES must be between 1 and "
            f"{MAX_BODY_BYTES_LIMIT} bytes (got {value})."
        )
    return value


def _too_large_payload(limit: int) -> dict[str, Any]:
    return {
        "ok": False,
        "error_type": "payload_too_large",
        "message": (
            f"Request body exceeds the {limit}-byte limit "
            "(MCP_HTTP_MAX_BODY_BYTES). Send a smaller JSON-RPC message."
        ),
        "max_bytes": limit,
    }


class _BearerAuthAndHealthMiddleware:
    """ASGI middleware: open GET /health, bearer-token gate for everything
    else, and the issue #6 bounded request body (structured 413 before the
    SDK parses anything; the SDK's own limit middleware is the chunked-body
    backstop and its plain 413 is rewritten to the structured payload here).
    """

    def __init__(self, app: Any, token: str, max_body_bytes: int) -> None:
        self.app = app
        self.token = token
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path == "/health":
            await _send_json(
                send,
                200,
                {"status": "ok", "service": APP_NAME, "version": APP_VERSION, "transport": "http"},
            )
            return
        headers = dict(scope.get("headers") or [])
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        scheme, _, rest = authorization.partition(" ")
        authorized = scheme.strip().lower() == "bearer" and secrets.compare_digest(rest.strip(), self.token)
        if not authorized:
            await _send_json(
                send,
                401,
                {
                    "ok": False,
                    "error_type": "unauthorized",
                    "message": "Missing or invalid bearer token. Send 'Authorization: Bearer <API_ACCESS_TOKEN>' (minimum 32 characters; generate with: openssl rand -hex 32).",
                },
            )
            return
        # Issue #6: declared Content-Length over the limit is rejected here,
        # before any buffering (the SDK middleware catches chunked overflow).
        declared = headers.get(b"content-length", b"").decode("latin-1").strip()
        if declared:
            try:
                if int(declared) > self.max_body_bytes:
                    await _send_json(send, 413, _too_large_payload(self.max_body_bytes))
                    return
            except ValueError:
                pass
        await self.app(scope, receive, _structured_413_send(send, self.max_body_bytes))


def _structured_413_send(send: Any, limit: int) -> Any:
    """Rewrite the SDK middleware's plain-text 413 into the structured payload."""
    state = {"replacing": False, "sent": False}

    async def wrapped(message: dict[str, Any]) -> None:
        if message.get("type") == "http.response.start":
            if message.get("status") == 413:
                state["replacing"] = True
                body = json.dumps(_too_large_payload(limit)).encode()
                await send(
                    {
                        "type": "http.response.start",
                        "status": 413,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                            (b"cache-control", b"no-store"),
                        ],
                    }
                )
                return
            await send(message)
            return
        if message.get("type") == "http.response.body":
            if state["replacing"]:
                if not state["sent"]:
                    state["sent"] = True
                    await send({"type": "http.response.body", "body": json.dumps(_too_large_payload(limit)).encode()})
                return
            await send(message)
            return
        await send(message)

    return wrapped


def _transport_security() -> tuple[Any, bool]:
    """Issue #6: explicit allowed Hosts/Origins via SDK transport security.

    Returns (settings, configured). When MCP_ALLOWED_HOSTS/MCP_ALLOWED_ORIGINS
    are set, DNS-rebinding protection is ENABLED with those values (exact
    match, or a ``:*`` wildcard-port pattern); otherwise protection stays
    disabled for plain reverse-proxy deployments (documented). Absent Origin
    headers are accepted by the SDK for non-browser MCP clients.
    """
    hosts = sorted(_csv_env("MCP_ALLOWED_HOSTS") or [])
    origins = sorted(_csv_env("MCP_ALLOWED_ORIGINS") or [])
    configured = bool(hosts or origins)
    if TransportSecuritySettings is None:
        return None, configured
    return (
        TransportSecuritySettings(
            enable_dns_rebinding_protection=configured,
            allowed_hosts=hosts,
            allowed_origins=origins,
        ),
        configured,
    )


def _run_http(host: str, port: int, token: str) -> None:
    import uvicorn

    max_body_bytes = _max_body_bytes()
    security, configured = _transport_security()
    kwargs: dict[str, Any] = {
        "streamable_http_path": "/mcp",
        "host": host,
        "max_request_body_size": max_body_bytes,
    }
    if security is not None:
        kwargs["transport_security"] = security
    app = mcp.streamable_http_app(**kwargs)
    wrapped = _BearerAuthAndHealthMiddleware(app, token, max_body_bytes)
    print(
        f"[{APP_NAME} mcp] streamable HTTP on http://{host}:{port}/mcp "
        f"(bearer auth; GET /health open; body limit {max_body_bytes} bytes; "
        f"host/origin validation {'ENABLED' if configured else 'disabled'})",
        file=sys.stderr,
    )
    uvicorn.run(wrapped, host=host, port=port, log_level="info")


def _main() -> None:
    global _READ_ONLY
    load_dotenv(ENV_PATH, override=False)
    _READ_ONLY = _env_flag("NPM_READ_ONLY")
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