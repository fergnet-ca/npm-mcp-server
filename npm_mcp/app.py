"""Per-build wiring: assemble one server instance (issue #7 split).

``build_app`` creates the ServerState, the MCPServer (with the bundled
instructions), registers the skill:// resources, the 52 typed tool handlers
and — in meta mode — the collapsed npm_discover/npm_call surface. Nothing is
shared between builds, so the test suite can load several configurations in
one process.
"""
from __future__ import annotations

import atexit
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Callable

try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer
except ImportError:  # mcp 1.x (stdio only)
    from mcp.server.fastmcp import FastMCP as MCPServer

from npm_mcp import client, registry, resources, tools
from npm_mcp.config import APP_NAME, APP_VERSION
from npm_mcp.state import ServerState


def build_instructions(meta_tools: bool) -> str:
    """The MCP instructions string, unchanged from the pre-split server.py."""
    instructions = (
        "Nginx Proxy Manager MCP server. Configure NPM_API_BASE_URL, NPM_API_EMAIL "
        "and NPM_API_PASSWORD in the environment (or ~/.hermes/.env). Transport is "
        "chosen by MCP_TRANSPORT (stdio default, http = streamable HTTP with "
        "API_ACCESS_TOKEN bearer auth). Bundled usage guidance ships as MCP "
        "resources: call resources/list, then read the relevant skill://<domain> "
        "resource (skill://index lists them all) before using tools in that domain."
    )
    if meta_tools:
        instructions += (
            " Meta-tool mode is active (MCP_META_TOOLS=true): this server exposes "
            "npm_discover(query) and npm_call(tool, args) instead of the typed "
            "tools. Discover a tool's input schema with npm_discover, then run it "
            "with npm_call."
        )
    return instructions


@dataclass
class BuiltApp:
    """One assembled server build."""

    state: ServerState
    mcp: Any
    handlers: dict[str, Callable[..., Any]]
    resource_count: int


def build_app(*, meta_tools: bool, skills_dir: Path) -> BuiltApp:
    state = ServerState(meta_tools=meta_tools)
    try:
        mcp = MCPServer(APP_NAME, version=APP_VERSION, instructions=build_instructions(meta_tools))
    except TypeError:  # mcp 1.x FastMCP has no version kwarg
        mcp = MCPServer(APP_NAME, instructions=build_instructions(meta_tools))
    resource_count = resources.register_skill_resources(mcp, skills_dir)
    handlers = tools.register_tools(state, mcp)
    if meta_tools:
        registry.register_meta_tools(state, mcp)
    atexit.register(partial(client.close_client, state))
    return BuiltApp(state=state, mcp=mcp, handlers=handlers, resource_count=resource_count)