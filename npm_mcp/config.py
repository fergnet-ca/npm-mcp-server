"""Configuration constants and environment parsing (issue #7 split).

Everything here is pure: constants, env-flag helpers, the cached NPM config
read, and the issue #8 timeout validation. Mutable per-load state lives in
``npm_mcp.state.ServerState``.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import load_dotenv

APP_NAME = "nginx-proxy-manager"
APP_VERSION = "2026.12.03"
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
SECRET_KEY_EXACT = frozenset(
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
SECRET_KEY_SUFFIXES = ("_secret", "_token", "_password", "_credentials", "_key")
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

USER_ROLES = {"admin", "user"}
SETTING_VALUES = {"congratulations", "404", "444", "redirect", "html"}

def env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def csv_env(name: str) -> set[str] | None:
    raw = os.getenv(name)
    if raw is None:
        return None
    entries = {item.strip() for item in raw.split(",") if item.strip()}
    return entries or None


def config(state) -> dict[str, str]:
    """Cached NPM credentials from the environment (per-build state)."""
    with state.config_lock:
        if state.config_cache is None:
            if not state.env_loaded:
                load_dotenv(ENV_PATH, override=False)
                state.env_loaded = True
            state.config_cache = {
                "base_url": os.getenv("NPM_API_BASE_URL", "").strip().rstrip("/"),
                "email": os.getenv("NPM_API_EMAIL", "").strip(),
                "password": os.getenv("NPM_API_PASSWORD", "").strip(),
            }
        return dict(state.config_cache)


def missing_config(cfg: dict[str, str]) -> list[str]:
    missing: list[str] = []
    if not cfg["base_url"]:
        missing.append("NPM_API_BASE_URL")
    if not cfg["email"]:
        missing.append("NPM_API_EMAIL")
    if not cfg["password"]:
        missing.append("NPM_API_PASSWORD")
    return missing

def needs_configuration(cfg: dict[str, str]) -> dict[str, Any]:
    return {
        "ok": False,
        "needs_configuration": True,
        "message": "Nginx Proxy Manager MCP tool needs configuration. Add the missing values to ~/.hermes/.env (or the container environment) and restart.",
        "missing": missing_config(cfg),
        "example": {
            "NPM_API_BASE_URL": "https://npm.example.com",
            "NPM_API_EMAIL": "you@example.com",
            "NPM_API_PASSWORD": "your-password",
        },
    }

def api_timeout() -> float:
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

def cert_request_timeout() -> float:
    """Issue #8: explicit longer floor for certificate operations (DNS
    challenges and issuances can outlive the default request timeout)."""
    return max(api_timeout(), CERT_TIMEOUT_SECONDS)
