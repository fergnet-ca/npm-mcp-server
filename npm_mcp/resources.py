"""Issue #7 split: bundled skills/ Markdown shipped as skill:// MCP resources.

Resources are registered per server build from the skills directory that ships
next to server.py (/app/skills in the Docker image, skills/ in a git clone);
a missing directory degrades to zero resources with a warning.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable

from npm_mcp.config import APP_NAME

def skill_description(path: Path) -> str:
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


def make_skill_reader(path: Path) -> Callable[[], str]:
    """Zero-parameter read handler for a static skill resource."""

    def _read() -> str:
        return path.read_text(encoding="utf-8")

    return _read


def register_skill_resources(mcp, skills_dir) -> int:
    """Register every skills/*.md file as an MCP resource. Returns the count."""
    if not skills_dir.is_dir():
        print(
            f"[{APP_NAME} mcp] warning: skills directory not found at {skills_dir}; "
            "no skill resources registered.",
            file=sys.stderr,
        )
        return 0
    count = 0
    for path in sorted(skills_dir.glob("*.md")):
        if path.name == "README.md":
            uri, name = "skill://index", "index"
        else:
            uri, name = f"skill://{path.stem}", path.stem
        mcp.resource(
            uri,
            name=name,
            description=skill_description(path),
            mime_type="text/markdown",
        )(make_skill_reader(path))
        count += 1
    return count
