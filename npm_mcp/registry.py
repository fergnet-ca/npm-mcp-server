"""Issue #7 split: tool registration, guards, meta dispatch and tool policy.

- ``tool_factory`` is the per-build ``@tool`` decorator (typed registration or
  meta catalogue, with the issue #1 annotations fail-fast).
- ``tool_guard`` wraps handlers: issue #5 read-only enforcement plus the
  structured error mapping.
- ``register_meta_tools`` builds the collapsed npm_discover/npm_call surface.
- ``apply_tool_policy`` issues #4/#5: wildcard allow/deny + read-only hiding,
  evaluated against the canonical catalogue before anything is advertised.
"""
from __future__ import annotations

import difflib
import fnmatch
import inspect
import sys
from functools import partial, wraps
from typing import Any, Callable, ParamSpec, TypeVar

import httpx
from pydantic import ValidationError

try:  # mcp >= 2.0
    from mcp.server.mcpserver.tools.base import Tool
except ImportError:  # mcp 1.x
    try:
        from mcp.server.fastmcp.tools.base import Tool
    except ImportError:
        Tool = None  # type: ignore[assignment]

from npm_mcp import annotations, config
from npm_mcp.config import APP_NAME
from npm_mcp.types import P, R

def tool_error(message: str, **extra: Any) -> dict[str, Any]:
    payload = {
        "ok": False,
        "needs_configuration": False,
        "message": message,
    }
    payload.update(extra)
    return payload


def tool_guard(state, func: Callable[P, R]) -> Callable[P, Any]:
    """Wrap a handler: read-only enforcement + structured error mapping.

    Sync handlers get the original wrapper; async handlers (npm_call) get an
    equivalent async wrapper. Error mapping order is unchanged: ValueError ->
    validation_error, httpx.HTTPError -> HTTP error, anything else -> generic.
    """

    def _blocked(name: str) -> dict[str, Any]:
        return tool_error(
            f"Read-only mode (NPM_READ_ONLY=true): '{name}' is a write tool and was blocked.",
            error_type="read_only",
            tool=name,
        )

    def _map_error(exc: BaseException) -> dict[str, Any]:
        if isinstance(exc, ValueError):
            return tool_error(str(exc), error_type="validation_error")
        if isinstance(exc, httpx.HTTPError):
            return tool_error("HTTP client error talking to Nginx Proxy Manager.", error=str(exc))
        return tool_error("Unexpected server error.", error=str(exc), error_type=type(exc).__name__)

    if inspect.iscoroutinefunction(func):

        @wraps(func)
        async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
            name = func.__name__
            if state.read_only and annotations.is_write_tool(name):
                return _blocked(name)
            try:
                return await func(*args, **kwargs)
            except Exception as exc:
                return _map_error(exc)

        return async_wrapper

    @wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
        name = func.__name__
        if state.read_only and annotations.is_write_tool(name):
            return _blocked(name)
        try:
            return func(*args, **kwargs)
        except Exception as exc:
            return _map_error(exc)

    return wrapper


def tool_factory(state, mcp):
    """Return the ``@tool(description=...)`` registration decorator (issue #7).

    Typed mode (default): identical to ``@mcp.tool(description=...)`` applied
    to the guarded handler, plus its catalogue annotations. Meta mode:
    catalogue the handler for npm_discover/npm_call instead of exposing it on
    the server.
    """

    def tool(description: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            guarded = tool_guard(state, func)
            ann = annotations.tool_annotations(func.__name__)
            if not state.meta_tools:
                return mcp.tool(description=description, annotations=ann)(guarded)
            if Tool is None:
                sys.exit("MCP_META_TOOLS=true requires the mcp SDK Tool class (mcp 1.x or 2.x).")
            state.tool_registry[func.__name__] = {
                "tool": Tool.from_function(
                    func, name=func.__name__, description=description, annotations=ann
                ),
                "fn": guarded,
            }
            return guarded

        return decorator

    return tool


def register_meta_tools(state, mcp) -> None:
    """Expose the collapsed two-tool meta surface (meta mode only)."""

    @mcp.tool(
        description=(
            "Search the NPM tool catalog by keyword. Returns matching tool names, "
            "descriptions, compact input schemas and annotation hints. Invoke a "
            "tool with npm_call(tool=<name>, args=<arguments>). Works without any "
            "NPM credentials configured (schema lookup only)."
        ),
        annotations=annotations.tool_annotations("npm_discover"),
    )
    @partial(tool_guard, state)
    def npm_discover(query: str) -> dict[str, Any]:
        needle = (query or "").strip().lower()
        matches: list[dict[str, Any]] = []
        for name in sorted(state.tool_registry):
            if name in state.policy_excluded or name in state.read_only_hidden:
                continue
            entry = state.tool_registry[name]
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
        annotations=annotations.tool_annotations("npm_call"),
    )
    @partial(tool_guard, state)
    async def npm_call(tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        name = (tool or "").strip()
        entry = state.tool_registry.get(name)
        if entry is None:
            close = difflib.get_close_matches(name, sorted(state.tool_registry), n=5, cutoff=0.2)
            return tool_error(
                f"Unknown tool '{name}'.",
                error_type="unknown_tool",
                close_matches=close,
                known_tool_count=len(state.tool_registry),
            )
        if name in state.read_only_hidden:
            # Issue #5 filter order: read-only hiding precedes allow/deny, so
            # a write tool reports read_only even when the policy also excludes it.
            return tool_error(
                f"Read-only mode (NPM_READ_ONLY=true): '{name}' is a write tool and was blocked.",
                error_type="read_only",
                tool=name,
            )
        if name in state.policy_excluded:
            return tool_error(
                f"Tool '{name}' is excluded by the current MCP_TOOLS_ALLOW/MCP_TOOLS_DENY policy.",
                error_type="tool_not_allowed",
                tool=name,
            )
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return tool_error(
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
            return tool_error(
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
        f"only ({len(state.tool_registry)} tools catalogued).",
        file=sys.stderr,
    )


def pattern_matches(name: str, patterns: set[str]) -> bool:
    """Case-sensitive fnmatch glob match (issue #4).

    Plain names contain no glob metacharacters, so exact-match behaviour of
    existing configurations is unchanged; ``*`` (and ``?``/``[seq]``) extend
    selection to groups.
    """
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def policy_excludes(name: str, allow: set[str] | None, deny: set[str] | None) -> bool:
    # Deny wins over allow — exactly or by glob (issue #4).
    if deny is not None and pattern_matches(name, deny):
        return True
    if allow is not None and not pattern_matches(name, allow) and name not in annotations.META_TOOL_NAMES:
        return True
    return False


def malformed_patterns(patterns: set[str]) -> list[str]:
    """Patterns with an unclosed ``[`` character class (issue #4 validation)."""
    malformed = []
    for pattern in sorted(patterns):
        for index, char in enumerate(pattern):
            if char == "[" and "]" not in pattern[index + 1:]:
                malformed.append(pattern)
                break
    return malformed


def validate_policy(label: str, patterns: set[str] | None, known: set[str]) -> list[str]:
    """Issue #4 startup validation: malformed + unmatched policy patterns.

    A pattern is unmatched when it matches no name in the canonical catalogue
    (registered tools plus, in meta mode, the catalogued tool names) — a typo
    in a deny rule would otherwise fail open silently.
    """
    if not patterns:
        return []
    problems = [
        f"{label} pattern '{pattern}' is malformed (unclosed '[' character class)"
        for pattern in malformed_patterns(patterns)
    ]
    problems += [
        f"{label} pattern '{pattern}' matches no catalogued tool"
        for pattern in sorted(patterns)
        if not any(fnmatch.fnmatchcase(name, pattern) for name in known)
    ]
    return problems


def apply_tool_policy(state, mcp, allow: set[str] | None, deny: set[str] | None) -> None:
    # mcp SDK 2.0 internal registry; stable across 2.x.
    registry = mcp._tool_manager._tools
    names = set(registry)
    # Meta mode: catalogued names are policy-eligible too, so validation and
    # filtering consider them as known names. The policy is evaluated against
    # the canonical catalogue BEFORE any tool is advertised (issue #4).
    known = names | set(state.tool_registry)
    problems = validate_policy("MCP_TOOLS_ALLOW", allow, known) + validate_policy(
        "MCP_TOOLS_DENY", deny, known
    )
    if problems:
        if config.env_flag("MCP_TOOLS_POLICY_STRICT", default=True):
            sys.exit(
                f"[{APP_NAME} mcp] invalid tool policy: {'; '.join(problems)}. "
                "Fix the patterns (fnmatch globs; '*' is supported) or set "
                "MCP_TOOLS_POLICY_STRICT=false to warn instead of failing."
            )
        for problem in problems:
            print(f"[{APP_NAME} mcp] warning: {problem}", file=sys.stderr)
    # Issue #5: read-only filtering applies BEFORE wildcard allow/deny.
    read_only_hidden = annotations.WRITE_TOOLS if state.read_only else frozenset()
    hidden_read_only: list[str] = []
    hidden_policy: list[str] = []
    for name in sorted(names):
        if name in read_only_hidden:
            del registry[name]
            state.read_only_hidden.add(name)
            hidden_read_only.append(name)
        elif policy_excludes(name, allow, deny):
            del registry[name]
            state.policy_excluded.add(name)
            hidden_policy.append(name)
    for name in sorted(state.tool_registry):
        if name in read_only_hidden:
            state.read_only_hidden.add(name)
            hidden_read_only.append(name)
        elif policy_excludes(name, allow, deny):
            state.policy_excluded.add(name)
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
