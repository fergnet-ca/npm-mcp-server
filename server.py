#!/usr/bin/env python3
from __future__ import annotations

import atexit
import os
import time
from functools import wraps
from pathlib import Path
from threading import Lock
from typing import Any, Callable, Literal, ParamSpec, TypeVar

import httpx
from dotenv import load_dotenv
try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as MCPServer

APP_NAME = "nginx-proxy-manager"
ENV_PATH = Path.home() / ".hermes" / ".env"
DEFAULT_TIMEOUT = 30.0
TOKEN_TTL_SECONDS = 10 * 60

mcp = MCPServer(
    APP_NAME,
    instructions=(
        "A fuller Nginx Proxy Manager MCP server modeled on adamgell/nginx-proxy-manager-mcp, "
        "but configured from ~/.hermes/.env. Uses NPM_API_BASE_URL, NPM_API_EMAIL, and NPM_API_PASSWORD."
    ),
)

_TOKEN: str | None = None
_TOKEN_EXPIRES_AT: float = 0.0
_ENV_LOADED = False
_CONFIG_CACHE: dict[str, str] | None = None
_CLIENT: httpx.Client | None = None
_CONFIG_LOCK = Lock()
_AUTH_LOCK = Lock()
_CLIENT_LOCK = Lock()

P = ParamSpec("P")
R = TypeVar("R")
ForwardScheme = Literal["http", "https"]
CertificateProvider = Literal["letsencrypt", "other"]
KeyType = Literal["rsa", "ecdsa"]


def _tool_error(message: str, **extra: Any) -> dict[str, Any]:
    payload = {
        "ok": False,
        "needs_configuration": False,
        "message": message,
    }
    payload.update(extra)
    return payload


def _tool_guard(func: Callable[P, R]) -> Callable[P, Any]:
    @wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
        try:
            return func(*args, **kwargs)
        except ValueError as exc:
            return _tool_error(str(exc), error_type="validation_error")
        except httpx.HTTPError as exc:
            return _tool_error("HTTP client error talking to Nginx Proxy Manager.", error=str(exc))
        except Exception as exc:
            return _tool_error("Unexpected server error.", error=str(exc), error_type=type(exc).__name__)

    return wrapper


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
        "message": "Nginx Proxy Manager MCP tool needs configuration. Add the missing values to ~/.hermes/.env and restart Hermes.",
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


def _validate_port(value: int | None) -> int | None:
    if value is None:
        return None
    if not 1 <= value <= 65535:
        raise ValueError("forward_port must be between 1 and 65535")
    return value


def _validate_expand(expand: str | None, allowed: set[str]) -> str | None:
    if expand is None:
        return None
    if expand not in allowed:
        raise ValueError(f"expand must be one of: {', '.join(sorted(allowed))}")
    return expand


def _validate_api_path(path: str) -> str:
    cleaned = path.strip()
    if not cleaned:
        raise ValueError("path is required")
    if "://" in cleaned:
        raise ValueError("path must be a relative API path, not a full URL")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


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
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    caching_enabled: bool | None = None,
    block_exploits: bool | None = None,
    allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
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
                "forward_port": _validate_port(forward_port),
                "access_list_id": _validate_id("access_list_id", access_list_id),
                "certificate_id": _validate_id("certificate_id", certificate_id),
                "ssl_forced": ssl_forced,
                "caching_enabled": caching_enabled,
                "block_exploits": block_exploits,
                "allow_websocket_upgrade": allow_websocket_upgrade,
                "http2_support": http2_support,
                "hsts_enabled": hsts_enabled,
                "hsts_subdomains": hsts_subdomains,
                "advanced_config": advanced_config,
                "locations": locations,
            }
        ),
        include_default_advanced_config,
    )


def _build_redirection_host_payload(
    domain_names: list[str] | None = None,
    forward_domain_name: str | None = None,
    preserve_path: bool | None = None,
    certificate_id: int | None = None,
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
                "forward_domain_name": cleaned_forward_domain_name,
                "preserve_path": preserve_path,
                "certificate_id": _validate_id("certificate_id", certificate_id),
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


def _api_url(cfg: dict[str, str], path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return f"{cfg['base_url']}/api{path}"


def _get_client() -> httpx.Client:
    global _CLIENT
    with _CLIENT_LOCK:
        if _CLIENT is None:
            _CLIENT = httpx.Client(timeout=DEFAULT_TIMEOUT)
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
            return response.json()
        except ValueError:
            return {"raw_text": response.text[:2000], "content_type": content_type, "invalid_json": True}
    return {"raw_text": response.text[:2000], "content_type": content_type or None}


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
            data = _safe_response_payload(response)
            if not isinstance(data, dict):
                _TOKEN = None
                _TOKEN_EXPIRES_AT = 0.0
                return _tool_error(
                    "Authenticated to Nginx Proxy Manager but received an unexpected authentication response.",
                    path="/tokens",
                    auth_response_type=type(data).__name__,
                )
            token = data.get("token")
            if not token:
                _TOKEN = None
                _TOKEN_EXPIRES_AT = 0.0
                return _tool_error(
                    "Authenticated to Nginx Proxy Manager but no token was returned.",
                    auth_response_keys=sorted(data.keys()),
                )
            _TOKEN = str(token)
            _TOKEN_EXPIRES_AT = time.time() + TOKEN_TTL_SECONDS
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
            body = exc.response.text[:1000]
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

            response = client.request(
                method,
                _api_url(cfg, clean_path),
                params=params,
                json=json_body,
                headers={"Authorization": f"Bearer {auth['token']}"},
            )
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
        body = exc.response.text[:2000]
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


def _list(path: str, expand: str | None = None, *, allowed_expand: set[str] | None = None) -> dict[str, Any]:
    validated_expand = _validate_expand(expand, allowed_expand) if allowed_expand else expand
    params = {"expand": validated_expand} if validated_expand else None
    return _request("GET", path, params=params)


def _get(path: str, item_id: int) -> dict[str, Any]:
    return _request("GET", f"{path}/{_validate_id('id', item_id)}")


def _delete(path: str, item_id: int) -> dict[str, Any]:
    return _request("DELETE", f"{path}/{_validate_id('id', item_id)}")


def _toggle(path: str, item_id: int, action: str) -> dict[str, Any]:
    return _request("POST", f"{path}/{_validate_id('id', item_id)}/{action}")


@mcp.tool(description="Check whether the Nginx Proxy Manager MCP server is configured and can authenticate using ~/.hermes/.env.")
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


@mcp.tool(description="Check current authentication status for the configured Nginx Proxy Manager credentials.")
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


@mcp.tool(description="List all proxy hosts. Optional expand values include owner, certificate, or access_list.")
@_tool_guard
def npm_list_proxy_hosts(expand: Literal["owner", "certificate", "access_list"] | None = None) -> dict[str, Any]:
    return _list("/nginx/proxy-hosts", expand, allowed_expand={"owner", "certificate", "access_list"})


@mcp.tool(description="Get a specific proxy host by ID.")
@_tool_guard
def npm_get_proxy_host(id: int) -> dict[str, Any]:
    return _get("/nginx/proxy-hosts", id)


@mcp.tool(description="Create a new proxy host with explicit proxy-host fields only.")
@_tool_guard
def npm_create_proxy_host(
    domain_names: list[str],
    forward_scheme: ForwardScheme,
    forward_host: str,
    forward_port: int,
    access_list_id: int | None = None,
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    caching_enabled: bool | None = None,
    block_exploits: bool | None = None,
    allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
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
        advanced_config=advanced_config,
        locations=locations,
        include_default_advanced_config=True,
    )
    return _request("POST", "/nginx/proxy-hosts", json_body=payload)


@mcp.tool(description="Update an existing proxy host by ID with explicit proxy-host fields only.")
@_tool_guard
def npm_update_proxy_host(
    id: int,
    domain_names: list[str] | None = None,
    forward_scheme: ForwardScheme | None = None,
    forward_host: str | None = None,
    forward_port: int | None = None,
    access_list_id: int | None = None,
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    caching_enabled: bool | None = None,
    block_exploits: bool | None = None,
    allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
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
            advanced_config=advanced_config,
            locations=locations,
        ),
        "proxy host",
    )
    return _request("PUT", f"/nginx/proxy-hosts/{id}", json_body=payload)


@mcp.tool(description="Delete a proxy host by ID.")
@_tool_guard
def npm_delete_proxy_host(id: int) -> dict[str, Any]:
    return _delete("/nginx/proxy-hosts", id)


@mcp.tool(description="Enable a proxy host by ID.")
@_tool_guard
def npm_enable_proxy_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/proxy-hosts", id, "enable")


@mcp.tool(description="Disable a proxy host by ID.")
@_tool_guard
def npm_disable_proxy_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/proxy-hosts", id, "disable")


@mcp.tool(description="List SSL certificates. Optional expand values include owner.")
@_tool_guard
def npm_list_certificates(expand: Literal["owner"] | None = None) -> dict[str, Any]:
    return _list("/nginx/certificates", expand, allowed_expand={"owner"})


@mcp.tool(description="Create a new certificate with explicit certificate fields only.")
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
    return _request("POST", "/nginx/certificates", json_body=payload)


@mcp.tool(description="Renew a certificate by ID.")
@_tool_guard
def npm_renew_certificate(id: int) -> dict[str, Any]:
    _validate_id("id", id)
    return _request("POST", f"/nginx/certificates/{id}/renew")


@mcp.tool(description="Delete a certificate by ID.")
@_tool_guard
def npm_delete_certificate(id: int) -> dict[str, Any]:
    return _delete("/nginx/certificates", id)


@mcp.tool(description="List access lists. Optional expand values include owner, items, clients, or proxy_hosts.")
@_tool_guard
def npm_list_access_lists(
    expand: Literal["owner", "items", "clients", "proxy_hosts"] | None = None,
) -> dict[str, Any]:
    return _list("/nginx/access-lists", expand, allowed_expand={"owner", "items", "clients", "proxy_hosts"})


@mcp.tool(description="Create a new access list with explicit access-list fields only.")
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


@mcp.tool(description="Update an access list by ID with explicit access-list fields only.")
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


@mcp.tool(description="Delete an access list by ID.")
@_tool_guard
def npm_delete_access_list(id: int) -> dict[str, Any]:
    return _delete("/nginx/access-lists", id)


@mcp.tool(description="Get the hosts statistics report.")
@_tool_guard
def npm_get_hosts_report() -> dict[str, Any]:
    return _request("GET", "/reports/hosts")


@mcp.tool(description="List all redirection hosts. Optional expand values include owner or certificate.")
@_tool_guard
def npm_list_redirection_hosts(expand: Literal["owner", "certificate"] | None = None) -> dict[str, Any]:
    return _list("/nginx/redirection-hosts", expand, allowed_expand={"owner", "certificate"})


@mcp.tool(description="Get a specific redirection host by ID.")
@_tool_guard
def npm_get_redirection_host(id: int) -> dict[str, Any]:
    return _get("/nginx/redirection-hosts", id)


@mcp.tool(description="Create a new redirection host with explicit redirection-host fields only.")
@_tool_guard
def npm_create_redirection_host(
    domain_names: list[str],
    forward_domain_name: str,
    preserve_path: bool | None = None,
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    block_exploits: bool | None = None,
    advanced_config: str | None = None,
) -> dict[str, Any]:
    payload = _build_redirection_host_payload(
        domain_names=_clean_domain_names(domain_names, required=True),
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


@mcp.tool(description="Update an existing redirection host by ID with explicit redirection-host fields only.")
@_tool_guard
def npm_update_redirection_host(
    id: int,
    domain_names: list[str] | None = None,
    forward_domain_name: str | None = None,
    preserve_path: bool | None = None,
    certificate_id: int | None = None,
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


@mcp.tool(description="Delete a redirection host by ID.")
@_tool_guard
def npm_delete_redirection_host(id: int) -> dict[str, Any]:
    return _delete("/nginx/redirection-hosts", id)


@mcp.tool(description="Enable a redirection host by ID.")
@_tool_guard
def npm_enable_redirection_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/redirection-hosts", id, "enable")


@mcp.tool(description="Disable a redirection host by ID.")
@_tool_guard
def npm_disable_redirection_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/redirection-hosts", id, "disable")


@mcp.tool(description="List all 404/dead hosts. Optional expand values include owner or certificate.")
@_tool_guard
def npm_list_dead_hosts(expand: Literal["owner", "certificate"] | None = None) -> dict[str, Any]:
    return _list("/nginx/dead-hosts", expand, allowed_expand={"owner", "certificate"})


@mcp.tool(description="Get a specific 404/dead host by ID.")
@_tool_guard
def npm_get_dead_host(id: int) -> dict[str, Any]:
    return _get("/nginx/dead-hosts", id)


@mcp.tool(description="Create a new 404/dead host with explicit dead-host fields only.")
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


@mcp.tool(description="Update an existing 404/dead host by ID with explicit dead-host fields only.")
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


@mcp.tool(description="Delete a 404/dead host by ID.")
@_tool_guard
def npm_delete_dead_host(id: int) -> dict[str, Any]:
    return _delete("/nginx/dead-hosts", id)


@mcp.tool(description="Enable a 404/dead host by ID.")
@_tool_guard
def npm_enable_dead_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/dead-hosts", id, "enable")


@mcp.tool(description="Disable a 404/dead host by ID.")
@_tool_guard
def npm_disable_dead_host(id: int) -> dict[str, Any]:
    return _toggle("/nginx/dead-hosts", id, "disable")


@mcp.tool(description="Get the audit log. Optionally limit and offset the returned entries client-side.")
@_tool_guard
def npm_get_audit_log(limit: int = 100, offset: int = 0) -> dict[str, Any]:
    if limit < 0:
        raise ValueError("limit must be zero or greater")
    if offset < 0:
        raise ValueError("offset must be zero or greater")
    result = _request("GET", "/audit-log")
    if not result.get("ok"):
        return result
    data = result.get("data")
    if isinstance(data, list):
        sliced = data[offset:offset + limit]
        result["data"] = sliced
        result["pagination"] = {"limit": limit, "offset": offset, "returned": len(sliced), "total": len(data)}
    return result


@mcp.tool(description="List Nginx Proxy Manager users.")
@_tool_guard
def npm_list_users() -> dict[str, Any]:
    return _request("GET", "/users")


@mcp.tool(description="Make a raw GET request to a Nginx Proxy Manager API path under /api, for example /nginx/proxy-hosts or /audit-log.")
@_tool_guard
def npm_get(path: str) -> dict[str, Any]:
    return _request("GET", _validate_api_path(path))


if __name__ == "__main__":
    mcp.run(transport="stdio")
