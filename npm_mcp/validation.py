"""Issue #7 split: pure validation and payload builders for every NPM domain.

No state, no I/O: every function takes explicit arguments and raises
ValueError with the messages the structured error mapping surfaces.
"""
from __future__ import annotations

from typing import Any

from npm_mcp.config import SETTING_VALUES, USER_ROLES
from npm_mcp.types import (
    AccessListExpand,
    CertificateProvider,
    CertificateRef,
    ForwardScheme,
    ForwardSchemeAuto,
    HostExpand,
    KeyType,
    ProxyHostExpand,
    SettingValue,
)

def omit_none(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if value is not None}


def with_default_advanced_config(payload: dict[str, Any], include_default_advanced_config: bool) -> dict[str, Any]:
    if include_default_advanced_config and "advanced_config" not in payload:
        payload["advanced_config"] = ""
    return payload


def require_update_payload(payload: dict[str, Any], resource_name: str) -> dict[str, Any]:
    if not payload:
        raise ValueError(f"At least one {resource_name} field must be provided for update")
    return payload


def clean_domain_names(domain_names: list[str] | None, *, required: bool = False) -> list[str] | None:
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


def validate_id(name: str, value: int | None) -> int | None:
    if value is None:
        return None
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def validate_cert_ref(name: str, value: CertificateRef | None) -> CertificateRef | None:
    if value is None:
        return None
    if value == "new":
        return "new"
    if isinstance(value, int) and value > 0:
        return value
    raise ValueError(f"{name} must be a positive integer or 'new'")


def validate_port(value: int | None, name: str = "port") -> int | None:
    if value is None:
        return None
    if not 1 <= value <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535")
    return value


def validate_http_code(value: int) -> int:
    if not 300 <= value <= 308:
        raise ValueError("forward_http_code must be between 300 and 308")
    return value


def validate_expand(expand: str | list[str] | None, allowed: set[str]) -> str | None:
    """Normalize an expand argument into NPM's comma-encoded query value.

    Accepts a single relation (back-compat), a comma-separated string, or a
    list of relations. Every value is validated against ``allowed`` (upstream
    rejects unknown relations with a 500, so this is the real guard) and
    duplicates are removed preserving order. Returns None when nothing is
    requested.
    """

    if expand is None:
        return None
    if isinstance(expand, str):
        values = [part.strip() for part in expand.split(",")]
    elif isinstance(expand, (list, tuple)):
        values = [str(part).strip() for part in expand]
    else:
        raise ValueError("expand must be a string or a list of strings")
    cleaned: list[str] = []
    for value in values:
        if not value:
            continue
        if value not in allowed:
            raise ValueError(f"expand must be one of: {', '.join(sorted(allowed))}")
        if value not in cleaned:
            cleaned.append(value)
    return ",".join(cleaned) or None


def expand_params(expand: str | list[str] | None, allowed: set[str]) -> dict[str, str] | None:
    validated = validate_expand(expand, allowed)
    return {"expand": validated} if validated else None


def validate_api_path(path: str) -> str:
    cleaned = path.strip()
    if not cleaned:
        raise ValueError("path is required")
    if "://" in cleaned:
        raise ValueError("path must be a relative API path, not a full URL")
    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return cleaned


def validate_user_id(value: str) -> str:
    cleaned = str(value).strip()
    if cleaned == "me":
        return cleaned
    if cleaned.isdigit() and int(cleaned) > 0:
        return cleaned
    raise ValueError("user_id must be 'me' or a positive integer ID")


def build_certificate_payload(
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
        cleaned_domains = clean_domain_names(domain_names, required=True)
        if certificate is not None or certificate_key is not None:
            raise ValueError("certificate and certificate_key are only valid for provider='other'")
    else:
        cleaned_domains = clean_domain_names(domain_names, required=False)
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

    meta = omit_none(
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

    return omit_none(
        {
            "provider": provider,
            "nice_name": nice_name.strip() if isinstance(nice_name, str) and nice_name.strip() else None,
            "domain_names": cleaned_domains,
            "meta": meta or None,
        }
    )


def sanitize_access_list_items(items: list[dict[str, Any]] | None) -> list[dict[str, str]] | None:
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


def sanitize_access_list_clients(clients: list[dict[str, Any]] | None) -> list[dict[str, str]] | None:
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


def build_access_list_payload(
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
    # NOTE: NPM only patches satisfy_any/pass_auth when name is present in the
    # same request; sending them alone is silently ignored upstream.
    return omit_none(
        {
            "name": cleaned_name,
            "satisfy_any": satisfy_any,
            "pass_auth": pass_auth,
            "items": sanitize_access_list_items(items),
            "clients": sanitize_access_list_clients(clients),
        }
    )


def build_proxy_host_payload(
    domain_names: list[str] | None = None,
    forward_scheme: ForwardScheme | None = None,
    forward_host: str | None = None,
    forward_port: int | None = None,
    access_list_id: int | None = None,
    certificate_id: CertificateRef | None = None,
    ssl_forced: bool | None = None,
    caching_enabled: bool | None = None,
    block_exploits: bool | None = None,
    allow_websocket_upgrade: bool | None = None,
    http2_support: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    trust_forwarded_proto: bool | None = None,
    advanced_config: str | None = None,
    locations: list[dict[str, Any]] | None = None,
    include_default_advanced_config: bool = False,
) -> dict[str, Any]:
    cleaned_forward_host = None
    if forward_host is not None:
        cleaned_forward_host = forward_host.strip()
        if not cleaned_forward_host:
            raise ValueError("forward_host must not be blank")
    return with_default_advanced_config(
        omit_none(
            {
                "domain_names": clean_domain_names(domain_names),
                "forward_scheme": forward_scheme,
                "forward_host": cleaned_forward_host,
                "forward_port": validate_port(forward_port, "forward_port"),
                "access_list_id": validate_id("access_list_id", access_list_id),
                "certificate_id": validate_cert_ref("certificate_id", certificate_id),
                "ssl_forced": ssl_forced,
                "caching_enabled": caching_enabled,
                "block_exploits": block_exploits,
                "allow_websocket_upgrade": allow_websocket_upgrade,
                "http2_support": http2_support,
                "hsts_enabled": hsts_enabled,
                "hsts_subdomains": hsts_subdomains,
                "trust_forwarded_proto": trust_forwarded_proto,
                "advanced_config": advanced_config,
                "locations": locations,
            }
        ),
        include_default_advanced_config,
    )


def build_redirection_host_payload(
    domain_names: list[str] | None = None,
    forward_scheme: ForwardSchemeAuto | None = None,
    forward_http_code: int | None = None,
    forward_domain_name: str | None = None,
    preserve_path: bool | None = None,
    certificate_id: CertificateRef | None = None,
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
    return with_default_advanced_config(
        omit_none(
            {
                "domain_names": clean_domain_names(domain_names),
                "forward_scheme": forward_scheme,
                "forward_http_code": validate_http_code(forward_http_code) if forward_http_code is not None else None,
                "forward_domain_name": cleaned_forward_domain_name,
                "preserve_path": preserve_path,
                "certificate_id": validate_cert_ref("certificate_id", certificate_id),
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


def build_dead_host_payload(
    domain_names: list[str] | None = None,
    certificate_id: int | None = None,
    ssl_forced: bool | None = None,
    hsts_enabled: bool | None = None,
    hsts_subdomains: bool | None = None,
    http2_support: bool | None = None,
    advanced_config: str | None = None,
    include_default_advanced_config: bool = False,
) -> dict[str, Any]:
    return with_default_advanced_config(
        omit_none(
            {
                "domain_names": clean_domain_names(domain_names),
                "certificate_id": validate_id("certificate_id", certificate_id),
                "ssl_forced": ssl_forced,
                "hsts_enabled": hsts_enabled,
                "hsts_subdomains": hsts_subdomains,
                "http2_support": http2_support,
                "advanced_config": advanced_config,
            }
        ),
        include_default_advanced_config,
    )


def build_stream_payload(
    incoming_port: int | None = None,
    forwarding_host: str | None = None,
    forwarding_port: int | None = None,
    tcp_forwarding: bool | None = None,
    udp_forwarding: bool | None = None,
    certificate_id: int | None = None,
    meta: dict[str, Any] | None = None,
    domain_names: list[str] | None = None,
) -> dict[str, Any]:
    cleaned_forwarding_host = None
    if forwarding_host is not None:
        cleaned_forwarding_host = forwarding_host.strip()
        if not cleaned_forwarding_host:
            raise ValueError("forwarding_host must not be blank")
    return omit_none(
        {
            "incoming_port": validate_port(incoming_port, "incoming_port"),
            "forwarding_host": cleaned_forwarding_host,
            "forwarding_port": validate_port(forwarding_port, "forwarding_port"),
            "tcp_forwarding": tcp_forwarding,
            "udp_forwarding": udp_forwarding,
            "certificate_id": validate_id("certificate_id", certificate_id),
            "meta": meta,
            "domain_names": clean_domain_names(domain_names),
        }
    )


def build_user_payload(
    name: str | None = None,
    nickname: str | None = None,
    email: str | None = None,
    roles: list[str] | None = None,
    is_disabled: bool | None = None,
    auth_secret: str | None = None,
    *,
    require_core: bool = False,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for label, value in (("name", name), ("nickname", nickname), ("email", email)):
        if value is None:
            if require_core:
                raise ValueError(f"{label} is required")
            continue
        cleaned = str(value).strip()
        if not cleaned:
            raise ValueError(f"{label} must not be blank")
        payload[label] = cleaned
    if roles is not None:
        cleaned_roles = [str(role).strip() for role in roles if str(role).strip()]
        if not cleaned_roles:
            raise ValueError("roles must not be empty when provided")
        invalid = [role for role in cleaned_roles if role not in USER_ROLES]
        if invalid:
            raise ValueError(f"roles must be from {', '.join(sorted(USER_ROLES))}; invalid: {', '.join(invalid)}")
        payload["roles"] = cleaned_roles
    if is_disabled is not None:
        payload["is_disabled"] = is_disabled
    if auth_secret is not None:
        payload["auth"] = {"type": "password", "secret": auth_secret}
    return payload


def build_setting_payload(
    value: SettingValue | None = None,
    redirect_domain: str | None = None,
    html: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if value is not None:
        if value not in SETTING_VALUES:
            raise ValueError(f"value must be one of: {', '.join(sorted(SETTING_VALUES))}")
        payload["value"] = value
    meta: dict[str, Any] = {}
    if redirect_domain is not None:
        cleaned = redirect_domain.strip()
        if not cleaned:
            raise ValueError("redirect_domain must not be blank")
        meta["redirect"] = cleaned
    if html is not None:
        meta["html"] = html
    if meta:
        payload["meta"] = meta
    return payload
