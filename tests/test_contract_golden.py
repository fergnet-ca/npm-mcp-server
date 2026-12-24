"""Golden contract snapshot (issue #3 item 3 / issue #7 dependency).

tests/golden/contract.json fingerprints the FULL tool surface (count, names,
descriptions, input-schema hashes) and resource URIs for BOTH modes. Later
cards diff against this file to prove no regressions; a mismatch fails here
with a readable list of what changed.

Regenerate intentionally after an approved contract change:
    UPDATE_GOLDEN=1 python -m pytest tests/test_contract_golden.py
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from conftest import REPO_ROOT, boot, load_server

GOLDEN_PATH = Path(__file__).parent / "golden" / "contract.json"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fingerprint(server, mode: str) -> dict:
    """Deterministic fingerprint of the registered tool/resource surface."""
    if mode == "typed":
        tools = server.mcp._tool_manager._tools
        entries = [
            {
                "name": tool.name,
                "description": tool.description or "",
                "input_schema_sha256": _sha(
                    json.dumps(tool.parameters, sort_keys=True, separators=(",", ":"))
                ),
            }
            for tool in tools.values()
        ]
    else:  # meta: registered surface is npm_discover/npm_call; catalogue the rest
        entries = []
        for name, entry in server._TOOL_REGISTRY.items():
            tool = entry["tool"]
            entries.append(
                {
                    "name": name,
                    "description": tool.description or "",
                    "input_schema_sha256": _sha(
                        json.dumps(tool.parameters, sort_keys=True, separators=(",", ":"))
                    ),
                }
            )
        registered = server.mcp._tool_manager._tools
        entries.extend(
            {
                "name": tool.name,
                "description": tool.description or "",
                "input_schema_sha256": _sha(
                    json.dumps(tool.parameters, sort_keys=True, separators=(",", ":"))
                ),
            }
            for tool in registered.values()
        )
    entries.sort(key=lambda e: e["name"])

    resources = sorted(server.mcp._resource_manager._resources.values(), key=lambda r: r.uri)
    resource_entries = [
        {
            "uri": res.uri,
            "name": res.name,
            "description_sha256": _sha(res.description or ""),
        }
        for res in resources
    ]
    return {
        "tool_count": len(entries),
        "tools": entries,
        "resource_count": len(resource_entries),
        "resources": resource_entries,
    }


def _build_golden() -> dict:
    typed = load_server()
    typed_fp = _fingerprint(typed, "typed")
    typed._close_client()

    meta = load_server(MCP_META_TOOLS="true")
    boot(meta)
    meta_fp = _fingerprint(meta, "meta")
    meta._close_client()

    return {
        "note": (
            "Golden contract snapshot of the npm-mcp-server MCP surface. "
            "Regenerate with UPDATE_GOLDEN=1 after an approved change; "
            "test_contract_golden fails on drift."
        ),
        "typed": typed_fp,
        "meta": meta_fp,
    }


def _load_golden() -> dict:
    if not GOLDEN_PATH.exists():
        pytest.skip("golden contract file missing; regenerate with UPDATE_GOLDEN=1")
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


def _diff(label: str, expected: dict, actual: dict) -> list[str]:
    problems: list[str] = []
    if expected["tool_count"] != actual["tool_count"]:
        problems.append(f"{label}: tool count {expected['tool_count']} -> {actual['tool_count']}")
    exp = {t["name"]: t for t in expected["tools"]}
    act = {t["name"]: t for t in actual["tools"]}
    for name in sorted(set(exp) - set(act)):
        problems.append(f"{label}: tool removed: {name}")
    for name in sorted(set(act) - set(exp)):
        problems.append(f"{label}: tool added: {name}")
    for name in sorted(set(exp) & set(act)):
        if exp[name]["description"] != act[name]["description"]:
            problems.append(f"{label}: description changed: {name}")
        if exp[name]["input_schema_sha256"] != act[name]["input_schema_sha256"]:
            problems.append(f"{label}: input schema changed: {name}")
    exp_res = {r["uri"] for r in expected["resources"]}
    act_res = {r["uri"] for r in actual["resources"]}
    for uri in sorted(exp_res - act_res):
        problems.append(f"{label}: resource removed: {uri}")
    for uri in sorted(act_res - exp_res):
        problems.append(f"{label}: resource added: {uri}")
    return problems


def test_golden_contract_typed_and_meta():
    golden = _build_golden()
    if os.environ.get("UPDATE_GOLDEN") == "1":
        GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN_PATH.write_text(json.dumps(golden, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        pytest.skip("golden contract regenerated")

    expected = _load_golden()
    problems = _diff("typed", expected["typed"], golden["typed"])
    problems += _diff("meta", expected["meta"], golden["meta"])
    assert not problems, "contract drift:\n" + "\n".join(problems)


def test_golden_file_is_committed_and_complete():
    golden = _load_golden()
    # Counts are internally consistent; the catalogue itself is data-driven so
    # tool removals (e.g. npm_get in t_0f454251) only need a golden regen.
    assert golden["typed"]["tool_count"] == len(golden["typed"]["tools"])
    assert golden["meta"]["tool_count"] == golden["typed"]["tool_count"] + 2
    assert golden["typed"]["resource_count"] == len(golden["typed"]["resources"]) == 8
    assert golden["meta"]["resource_count"] == golden["typed"]["resource_count"]
    assert str(GOLDEN_PATH.relative_to(REPO_ROOT)).replace("\\", "/") == "tests/golden/contract.json"