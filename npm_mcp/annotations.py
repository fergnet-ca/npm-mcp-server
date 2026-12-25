"""Issue #1 annotation catalogue and the issue #5 read/write snapshot.

TOOL_ANNOTATIONS is the single source of truth for per-tool hints; WRITE_TOOLS
is snapshotted at import so a runtime catalogue edit cannot re-enable a blocked
write (enforcement consults the snapshot, never the live catalogue).
"""
from __future__ import annotations

import sys

from mcp.types import ToolAnnotations

from npm_mcp.config import APP_NAME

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

# The two meta-tool names: they stay registered under an allow list of
# catalogued names; only an explicit deny can exclude them.
META_TOOL_NAMES = ("npm_discover", "npm_call")

# Issue #5: the centralized read/write classification. Single source of truth
# is the issue #1 TOOL_ANNOTATIONS catalogue (readOnlyHint), snapshotted at
# import time so a runtime catalogue edit cannot re-enable a blocked write.
# The meta-tools are dispatch surfaces, not writes: npm_discover is a pure
# catalogue lookup and npm_call stays callable in read-only mode because its
# guarded dispatch blocks write tools itself.
WRITE_TOOLS = frozenset(
    name
    for name, hints in TOOL_ANNOTATIONS.items()
    if hints["readOnlyHint"] is False and name not in META_TOOL_NAMES
)

def is_write_tool(name: str) -> bool:
    """Central read/write classification (issue #5): TOOL_ANNOTATIONS snapshot."""
    return name in WRITE_TOOLS

def tool_annotations(name: str) -> ToolAnnotations:
    """Look up a tool's annotation hints in the issue #1 catalogue.

    Fails fast at import time if a registered tool has no catalogue entry,
    so annotations cannot silently drift from the tool surface.
    """

    entry = TOOL_ANNOTATIONS.get(name)
    if entry is None:
        sys.exit(f"[{APP_NAME} mcp] tool '{name}' is missing from TOOL_ANNOTATIONS (issue #1 catalogue).")
    return ToolAnnotations(**entry)
