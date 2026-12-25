"""Issue #2: central recursive redaction of secret-bearing fields.

Pure functions only; the client's chokepoints are ``safe_response_payload``
(response data) and ``redact_preview`` (error text previews).
"""
from __future__ import annotations

import json

import httpx

from npm_mcp.config import REDACTED, SECRET_KEY_EXACT, SECRET_KEY_SUFFIXES

def is_secret_key(key: str) -> bool:
    """Issue #2: known-secret field classification (case-insensitive)."""
    lowered = str(key).lower()
    return lowered in SECRET_KEY_EXACT or lowered.endswith(SECRET_KEY_SUFFIXES)


def redact(value: Any) -> Any:
    """Issue #2: central recursive redaction of secret-bearing fields.

    Replaces values of known secret fields with ``REDACTED`` at any nesting
    depth (objects and arrays); every other value — ids, names, domains,
    statuses, error messages — is preserved as a non-sensitive diagnostic.
    """
    if isinstance(value, dict):
        return {
            key: (REDACTED if is_secret_key(key) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def redact_preview(text: str, limit: int = 2000) -> str:
    """Issue #2: redact an upstream text preview (JSON-aware), then truncate."""
    truncated = text[:limit]
    try:
        parsed = json.loads(truncated)
    except ValueError:
        return truncated
    return json.dumps(redact(parsed))


def safe_response_payload(response: httpx.Response) -> Any:
    if not response.content:
        return None
    content_type = response.headers.get("content-type", "").lower()
    if "json" in content_type:
        try:
            return redact(response.json())
        except ValueError:
            return {
                "raw_text": redact_preview(response.text, 2000),
                "content_type": content_type,
                "invalid_json": True,
            }
    return {"raw_text": redact_preview(response.text, 2000), "content_type": content_type or None}
