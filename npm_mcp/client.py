"""Issue #7 split: the NPM HTTP client, login/token cache and request pipeline.

Stateful per server build (``state`` is the caller's ServerState): the httpx
client, the issue #8 token cache (JWT ``exp``-driven with bounded TTL
fallback), and the ``_request`` retry/auth-error-mapping logic. Redaction
chokepoints live in ``npm_mcp.redaction``.
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any

import httpx

from npm_mcp import config, redaction, registry, validation
from npm_mcp.config import TOKEN_REFRESH_MARGIN_SECONDS, TOKEN_TTL_SECONDS


def api_url(cfg: dict[str, str], path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return f"{cfg['base_url']}/api{path}"


def get_client(state) -> httpx.Client:
    with state.client_lock:
        if state.client is None:
            verify = not (os.getenv("NPM_API_VERIFY_SSL", "").strip().lower() in {"0", "false", "no", "off"})
            state.client = httpx.Client(timeout=config.api_timeout(), verify=verify)
        return state.client


def close_client(state) -> None:
    with state.client_lock:
        if state.client is not None:
            state.client.close()
            state.client = None


def token_expiry_epoch(token: str) -> float | None:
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


def authenticate(state, force: bool = False) -> dict[str, Any]:
    cfg = config.config(state)
    if config.missing_config(cfg):
        return config.needs_configuration(cfg)

    with state.auth_lock:
        now = state.clock.time()
        if not force and state.token and now < state.token_expires_at:
            return {
                "ok": True,
                "needs_configuration": False,
                "authenticated": True,
                "token_cached": True,
                "expires_at_epoch": state.token_expires_at,
                "token": state.token,
            }

        try:
            response = get_client(state).post(
                api_url(cfg, "/tokens"),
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
            data = redaction.redact(raw_payload) if raw_payload is not None else redaction.safe_response_payload(response)
            if not isinstance(data, dict):
                state.token = None
                state.token_expires_at = 0.0
                return registry.tool_error(
                    "Authenticated to Nginx Proxy Manager but received an unexpected authentication response.",
                    path="/tokens",
                    auth_response_type=type(data).__name__,
                )
            token = raw_payload.get("token") if isinstance(raw_payload, dict) else None
            if not token:
                state.token = None
                state.token_expires_at = 0.0
                if data.get("requires_2fa"):
                    message = (
                        "Authenticated to Nginx Proxy Manager but the account has 2FA enabled; "
                        "a token requires completing POST /tokens/2fa with a TOTP code, which "
                        "this server cannot do automatically. Use an account without 2FA, or "
                        "disable 2FA for it."
                    )
                else:
                    message = "Authenticated to Nginx Proxy Manager but no token was returned."
                return registry.tool_error(message, auth_response_keys=sorted(data.keys()))
            state.token = str(token)
            # Issue #8: respect the token's own expiry for cache timing, with a
            # refresh margin so the next login happens shortly BEFORE expiry.
            # Absent/invalid exp falls back to the bounded TTL.
            exp = token_expiry_epoch(state.token)
            state.token_expires_at = (
                exp - TOKEN_REFRESH_MARGIN_SECONDS if exp is not None else state.clock.time() + TOKEN_TTL_SECONDS
            )
            return {
                "ok": True,
                "needs_configuration": False,
                "authenticated": True,
                "token_cached": False,
                "expires_at_epoch": state.token_expires_at,
                "token": state.token,
            }
        except httpx.HTTPStatusError as exc:
            state.token = None
            state.token_expires_at = 0.0
            body = redaction.redact_preview(exc.response.text, 1000)
            message = "Nginx Proxy Manager rejected the configured credentials."
            if exc.response.status_code not in (401, 403):
                message = "Nginx Proxy Manager authentication request failed."
            return registry.tool_error(
                message,
                status_code=exc.response.status_code,
                path="/tokens",
                response_preview=body,
            )
        except Exception as exc:
            state.token = None
            state.token_expires_at = 0.0
            return registry.tool_error(
                "Unexpected error during Nginx Proxy Manager authentication.",
                path="/tokens",
                error=str(exc),
            )


def request(
    state,
    method: str,
    path: str,
    *,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    retry_auth: bool = True,
    request_timeout: float | None = None,
) -> dict[str, Any]:
    cfg = config.config(state)
    attempts = 2 if retry_auth else 1
    clean_path = validation.validate_api_path(path)

    try:
        client = get_client(state)
        for attempt in range(attempts):
            auth = authenticate(state, force=attempt > 0)
            if not auth.get("ok"):
                return auth

            kwargs: dict[str, Any] = {"headers": {"Authorization": f"Bearer {auth['token']}"}}
            if params is not None:
                kwargs["params"] = params
            if json_body is not None:
                kwargs["json"] = json_body
            if request_timeout is not None:
                kwargs["timeout"] = request_timeout
            response = client.request(method, api_url(cfg, clean_path), **kwargs)
            if response.status_code in (401, 403) and attempt + 1 < attempts:
                continue

            response.raise_for_status()
            data = redaction.safe_response_payload(response)
            return {
                "ok": True,
                "needs_configuration": False,
                "status_code": response.status_code,
                "path": clean_path,
                "data": data,
            }
    except httpx.HTTPStatusError as exc:
        body = redaction.redact_preview(exc.response.text, 2000)
        return registry.tool_error(
            "Nginx Proxy Manager API request failed.",
            status_code=exc.response.status_code,
            path=clean_path,
            response_preview=body,
        )
    except Exception as exc:
        return registry.tool_error(
            "Unexpected error talking to Nginx Proxy Manager.",
            path=clean_path,
            error=str(exc),
        )

    return registry.tool_error("Nginx Proxy Manager API request failed.", path=clean_path)


def list_items(state, path: str, expand: str | list[str] | None = None, *, allowed_expand: set[str] | None = None) -> dict[str, Any]:
    params = validation.expand_params(expand, allowed_expand) if allowed_expand else None
    return request(state, "GET", path, params=params)


def delete(state, path: str, item_id: int) -> dict[str, Any]:
    return request(state, "DELETE", f"{path}/{validation.validate_id('id', item_id)}")


def toggle(state, path: str, item_id: int, action: str) -> dict[str, Any]:
    return request(state, "POST", f"{path}/{validation.validate_id('id', item_id)}/{action}")
