"""Per-load mutable state for one server instance (issue #7 split).

Every build of the server (``npm_mcp.app.build_app``) constructs a fresh
ServerState and passes it explicitly to the modules that need it, so two
server instances loaded in one process (the test suite does this constantly)
never share clients, tokens, registries or policy sets. ``server.py`` also
forwards the legacy module-level mutable names (``_CLIENT``, ``_TOKEN``,
``_READ_ONLY``, ``_TOOL_REGISTRY``, ...) onto the instance for backwards
compatibility.
"""
from __future__ import annotations

import time
from threading import Lock
from typing import Any, Optional


class ServerState:
    """Mutable runtime state owned by a single server build."""

    def __init__(self, *, meta_tools: bool) -> None:
        self.meta_tools = meta_tools
        # The clock used for token-cache timing; server.py compatibility
        # patches this (legacy ``time`` global) in the fake-clock tests.
        self.clock = time
        self.client: Any = None  # httpx.Client | None
        self.token: Optional[str] = None
        self.token_expires_at: float = 0.0
        self.env_loaded = False
        self.config_cache: Optional[dict[str, str]] = None
        self.config_lock = Lock()
        self.auth_lock = Lock()
        self.client_lock = Lock()
        self.read_only = False
        # Meta-mode catalogue: {name: {"tool": sdk Tool, "fn": guarded handler}}
        self.tool_registry: dict[str, Any] = {}
        # Names excluded by MCP_TOOLS_ALLOW/MCP_TOOLS_DENY (issue #4).
        self.policy_excluded: set[str] = set()
        # Names hidden by NPM_READ_ONLY discovery filtering (issue #5).
        self.read_only_hidden: set[str] = set()