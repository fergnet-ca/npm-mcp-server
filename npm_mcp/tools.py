"""Issue #7 split: the 52 typed NPM tool handlers.

``register_tools`` defines every handler inside one factory call so each
server build gets its own closures over its ServerState and its own
registration onto the MCPServer (typed mode) or the meta catalogue. Handler
bodies are unchanged from the pre-split server.py; the legacy underscore
helper names are bound to partials/pure functions below.
"""
from __future__ import annotations

from functools import partial
from typing import Any

from npm_mcp import client, config, registry, validation
from npm_mcp.registry import tool_factory
from npm_mcp.types import (
    AccessListExpand,
    AccessListGetExpand,
    AuditLogExpand,
    CertificateExpand,
    CertificateProvider,
    CertificateRef,
    ForwardScheme,
    ForwardSchemeAuto,
    HostExpand,
    KeyType,
    ProxyHostExpand,
    SettingValue,
    UserExpand,
)

_missing_config = config.missing_config
_needs_configuration = config.needs_configuration
_cert_request_timeout = config.cert_request_timeout
_validate_id = validation.validate_id
_validate_cert_ref = validation.validate_cert_ref
_validate_port = validation.validate_port
_validate_http_code = validation.validate_http_code
_validate_user_id = validation.validate_user_id
_clean_domain_names = validation.clean_domain_names
_expand_params = validation.expand_params
_require_update_payload = validation.require_update_payload
_build_certificate_payload = validation.build_certificate_payload
_build_access_list_payload = validation.build_access_list_payload
_build_proxy_host_payload = validation.build_proxy_host_payload
_build_redirection_host_payload = validation.build_redirection_host_payload
_build_dead_host_payload = validation.build_dead_host_payload
_build_stream_payload = validation.build_stream_payload
_build_user_payload = validation.build_user_payload
_build_setting_payload = validation.build_setting_payload


def register_tools(state, mcp) -> dict[str, Any]:
    """Define and register every typed NPM tool handler for this build.

    Returns {name: guarded handler} so server.py can re-export the handlers as
    module-level attributes exactly like the pre-split server.py did.
    """
    tool = tool_factory(state, mcp)
    _list = partial(client.list_items, state)
    _request = partial(client.request, state)
    _delete = partial(client.delete, state)
    _toggle = partial(client.toggle, state)
    _authenticate = partial(client.authenticate, state)
    _config = partial(config.config, state)
    @tool(description="Check whether the Nginx Proxy Manager MCP server is configured and can authenticate using ~/.hermes/.env.")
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


    @tool(description="Check current authentication status for the configured Nginx Proxy Manager credentials.")
    def npm_auth_status() -> dict[str, Any]:
        cfg = _config()
        if _missing_config(cfg):
            return _needs_configuration(cfg)
        return {
            "ok": True,
            "needs_configuration": False,
            "authenticated": bool(state.token and state.clock.time() < state.token_expires_at),
            "expires_at_epoch": state.token_expires_at or None,
            "base_url": cfg["base_url"],
            "email": cfg["email"],
        }


    @tool(description="List all proxy hosts. expand accepts one relation or a list: owner, access_list, certificate.")
    def npm_list_proxy_hosts(
        expand: ProxyHostExpand | list[ProxyHostExpand] | None = None,
    ) -> dict[str, Any]:
        return _list("/nginx/proxy-hosts", expand, allowed_expand={"owner", "access_list", "certificate"})


    @tool(description="Get a specific proxy host by ID. expand accepts one relation or a list: owner, access_list, certificate.")
    def npm_get_proxy_host(
        id: int,
        expand: ProxyHostExpand | list[ProxyHostExpand] | None = None,
    ) -> dict[str, Any]:
        _validate_id("id", id)
        return _request("GET", f"/nginx/proxy-hosts/{id}", params=_expand_params(expand, {"owner", "access_list", "certificate"}))


    @tool(description="Create a new proxy host with explicit proxy-host fields only. certificate_id accepts 'new' to have NPM issue a quick Let's Encrypt certificate inline.")
    def npm_create_proxy_host(
        domain_names: list[str],
        forward_scheme: ForwardScheme,
        forward_host: str,
        forward_port: int,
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
            trust_forwarded_proto=trust_forwarded_proto,
            advanced_config=advanced_config,
            locations=locations,
            include_default_advanced_config=True,
        )
        return _request("POST", "/nginx/proxy-hosts", json_body=payload)


    @tool(description="Update an existing proxy host by ID with explicit proxy-host fields only. Unspecified fields are preserved (locations replaces the whole set).")
    def npm_update_proxy_host(
        id: int,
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
                trust_forwarded_proto=trust_forwarded_proto,
                advanced_config=advanced_config,
                locations=locations,
            ),
            "proxy host",
        )
        return _request("PUT", f"/nginx/proxy-hosts/{id}", json_body=payload)


    @tool(description="Delete a proxy host by ID.")
    def npm_delete_proxy_host(id: int) -> dict[str, Any]:
        return _delete("/nginx/proxy-hosts", id)


    @tool(description="Enable a proxy host by ID. Not idempotent: enabling an already-enabled host errors upstream.")
    def npm_enable_proxy_host(id: int) -> dict[str, Any]:
        return _toggle("/nginx/proxy-hosts", id, "enable")


    @tool(description="Disable a proxy host by ID. Not idempotent: disabling an already-disabled host errors upstream.")
    def npm_disable_proxy_host(id: int) -> dict[str, Any]:
        return _toggle("/nginx/proxy-hosts", id, "disable")


    @tool(
        description=(
            "List SSL certificates. expand accepts one relation or a list: owner, "
            "proxy_hosts, redirection_hosts, dead_hosts, streams."
        )
    )
    def npm_list_certificates(
        expand: CertificateExpand | list[CertificateExpand] | None = None,
    ) -> dict[str, Any]:
        return _list(
            "/nginx/certificates",
            expand,
            allowed_expand={"owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"},
        )


    @tool(
        description=(
            "Get a specific SSL certificate by ID. expand accepts one relation or a "
            "list: owner, proxy_hosts, redirection_hosts, dead_hosts, streams."
        )
    )
    def npm_get_certificate(
        id: int,
        expand: CertificateExpand | list[CertificateExpand] | None = None,
    ) -> dict[str, Any]:
        _validate_id("id", id)
        return _request(
            "GET",
            f"/nginx/certificates/{id}",
            params=_expand_params(
                expand, {"owner", "proxy_hosts", "redirection_hosts", "dead_hosts", "streams"}
            ),
        )


    @tool(description="List DNS providers available for Let's Encrypt DNS challenges, with their required credential fields.")
    def npm_list_dns_providers() -> dict[str, Any]:
        return _request("GET", "/nginx/certificates/dns-providers")


    @tool(description="Test HTTP (ACME) challenge reachability for the given domains. Read-only check; changes nothing.")
    def npm_test_http_challenge(domains: list[str]) -> dict[str, Any]:
        payload = {"domains": _clean_domain_names(domains, required=True)}
        return _request("POST", "/nginx/certificates/test-http", json_body=payload)


    @tool(description="Create a new certificate with explicit certificate fields only.")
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
        return _request("POST", "/nginx/certificates", json_body=payload, request_timeout=_cert_request_timeout())


    @tool(description="Renew a certificate by ID.")
    def npm_renew_certificate(id: int) -> dict[str, Any]:
        _validate_id("id", id)
        return _request("POST", f"/nginx/certificates/{id}/renew", request_timeout=_cert_request_timeout())


    @tool(description="Delete a certificate by ID.")
    def npm_delete_certificate(id: int) -> dict[str, Any]:
        return _delete("/nginx/certificates", id)


    @tool(
        description=(
            "List access lists. expand accepts one relation or a list: owner, items, "
            "clients. Every row includes proxy_host_count."
        )
    )
    def npm_list_access_lists(
        expand: AccessListExpand | list[AccessListExpand] | None = None,
    ) -> dict[str, Any]:
        return _list("/nginx/access-lists", expand, allowed_expand={"owner", "items", "clients"})


    @tool(
        description=(
            "Get a specific access list by ID. expand accepts one relation or a list: "
            "owner, items, clients, proxy_hosts."
        )
    )
    def npm_get_access_list(
        id: int,
        expand: AccessListGetExpand | list[AccessListGetExpand] | None = None,
    ) -> dict[str, Any]:
        _validate_id("id", id)
        return _request(
            "GET",
            f"/nginx/access-lists/{id}",
            params=_expand_params(expand, {"owner", "items", "clients", "proxy_hosts"}),
        )


    @tool(description="Create a new access list with explicit access-list fields only.")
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


    @tool(description="Update an access list by ID with explicit access-list fields only. items/clients replace the whole set; satisfy_any/pass_auth only apply when name is present in the same request.")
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


    @tool(description="Delete an access list by ID.")
    def npm_delete_access_list(id: int) -> dict[str, Any]:
        return _delete("/nginx/access-lists", id)


    @tool(description="Get the hosts statistics report.")
    def npm_get_hosts_report() -> dict[str, Any]:
        return _request("GET", "/reports/hosts")


    @tool(description="List all redirection hosts. expand accepts one relation or a list: owner, certificate.")
    def npm_list_redirection_hosts(
        expand: HostExpand | list[HostExpand] | None = None,
    ) -> dict[str, Any]:
        return _list("/nginx/redirection-hosts", expand, allowed_expand={"owner", "certificate"})


    @tool(description="Get a specific redirection host by ID. expand accepts one relation or a list: owner, certificate.")
    def npm_get_redirection_host(
        id: int,
        expand: HostExpand | list[HostExpand] | None = None,
    ) -> dict[str, Any]:
        _validate_id("id", id)
        return _request(
            "GET", f"/nginx/redirection-hosts/{id}", params=_expand_params(expand, {"owner", "certificate"})
        )


    @tool(description="Create a new redirection host. forward_scheme, forward_http_code and forward_domain_name are required by the NPM API.")
    def npm_create_redirection_host(
        domain_names: list[str],
        forward_scheme: ForwardSchemeAuto,
        forward_http_code: int,
        forward_domain_name: str,
        preserve_path: bool | None = None,
        certificate_id: CertificateRef | None = None,
        ssl_forced: bool | None = None,
        hsts_enabled: bool | None = None,
        hsts_subdomains: bool | None = None,
        http2_support: bool | None = None,
        block_exploits: bool | None = None,
        advanced_config: str | None = None,
    ) -> dict[str, Any]:
        payload = _build_redirection_host_payload(
            domain_names=_clean_domain_names(domain_names, required=True),
            forward_scheme=forward_scheme,
            forward_http_code=forward_http_code,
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


    @tool(description="Update an existing redirection host by ID with explicit fields only. Unspecified fields are preserved.")
    def npm_update_redirection_host(
        id: int,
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
    ) -> dict[str, Any]:
        _validate_id("id", id)
        payload = _require_update_payload(
            _build_redirection_host_payload(
                domain_names=domain_names,
                forward_scheme=forward_scheme,
                forward_http_code=forward_http_code,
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


    @tool(description="Delete a redirection host by ID.")
    def npm_delete_redirection_host(id: int) -> dict[str, Any]:
        return _delete("/nginx/redirection-hosts", id)


    @tool(description="Enable a redirection host by ID. Not idempotent.")
    def npm_enable_redirection_host(id: int) -> dict[str, Any]:
        return _toggle("/nginx/redirection-hosts", id, "enable")


    @tool(description="Disable a redirection host by ID. Not idempotent.")
    def npm_disable_redirection_host(id: int) -> dict[str, Any]:
        return _toggle("/nginx/redirection-hosts", id, "disable")


    @tool(description="List all 404/dead hosts. expand accepts one relation or a list: owner, certificate.")
    def npm_list_dead_hosts(
        expand: HostExpand | list[HostExpand] | None = None,
    ) -> dict[str, Any]:
        return _list("/nginx/dead-hosts", expand, allowed_expand={"owner", "certificate"})


    @tool(description="Get a specific 404/dead host by ID. expand accepts one relation or a list: owner, certificate.")
    def npm_get_dead_host(
        id: int,
        expand: HostExpand | list[HostExpand] | None = None,
    ) -> dict[str, Any]:
        _validate_id("id", id)
        return _request("GET", f"/nginx/dead-hosts/{id}", params=_expand_params(expand, {"owner", "certificate"}))


    @tool(description="Create a new 404/dead host with explicit dead-host fields only.")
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


    @tool(description="Update an existing 404/dead host by ID with explicit dead-host fields only. Unspecified fields are preserved.")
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


    @tool(description="Delete a 404/dead host by ID.")
    def npm_delete_dead_host(id: int) -> dict[str, Any]:
        return _delete("/nginx/dead-hosts", id)


    @tool(description="Enable a 404/dead host by ID. Not idempotent.")
    def npm_enable_dead_host(id: int) -> dict[str, Any]:
        return _toggle("/nginx/dead-hosts", id, "enable")


    @tool(description="Disable a 404/dead host by ID. Not idempotent.")
    def npm_disable_dead_host(id: int) -> dict[str, Any]:
        return _toggle("/nginx/dead-hosts", id, "disable")


    @tool(description="List TCP/UDP streams. expand accepts one relation or a list: owner, certificate.")
    def npm_list_streams(
        expand: HostExpand | list[HostExpand] | None = None,
    ) -> dict[str, Any]:
        return _list("/nginx/streams", expand, allowed_expand={"owner", "certificate"})


    @tool(description="Get a specific stream by ID. expand accepts one relation or a list: owner, certificate.")
    def npm_get_stream(
        id: int,
        expand: HostExpand | list[HostExpand] | None = None,
    ) -> dict[str, Any]:
        _validate_id("id", id)
        return _request("GET", f"/nginx/streams/{id}", params=_expand_params(expand, {"owner", "certificate"}))


    @tool(description="Create a TCP/UDP stream. incoming_port, forwarding_host and forwarding_port are required; tcp_forwarding defaults to true upstream.")
    def npm_create_stream(
        incoming_port: int,
        forwarding_host: str,
        forwarding_port: int,
        tcp_forwarding: bool | None = None,
        udp_forwarding: bool | None = None,
        certificate_id: int | None = None,
        meta: dict[str, Any] | None = None,
        domain_names: list[str] | None = None,
    ) -> dict[str, Any]:
        payload = _build_stream_payload(
            incoming_port=incoming_port,
            forwarding_host=forwarding_host,
            forwarding_port=forwarding_port,
            tcp_forwarding=tcp_forwarding,
            udp_forwarding=udp_forwarding,
            certificate_id=certificate_id,
            meta=meta,
            domain_names=domain_names,
        )
        if "incoming_port" not in payload or "forwarding_host" not in payload or "forwarding_port" not in payload:
            raise ValueError("incoming_port, forwarding_host and forwarding_port are required")
        return _request("POST", "/nginx/streams", json_body=payload)


    @tool(description="Update a stream by ID with explicit fields only. Unspecified fields are preserved.")
    def npm_update_stream(
        id: int,
        incoming_port: int | None = None,
        forwarding_host: str | None = None,
        forwarding_port: int | None = None,
        tcp_forwarding: bool | None = None,
        udp_forwarding: bool | None = None,
        certificate_id: int | None = None,
        meta: dict[str, Any] | None = None,
        domain_names: list[str] | None = None,
    ) -> dict[str, Any]:
        _validate_id("id", id)
        payload = _require_update_payload(
            _build_stream_payload(
                incoming_port=incoming_port,
                forwarding_host=forwarding_host,
                forwarding_port=forwarding_port,
                tcp_forwarding=tcp_forwarding,
                udp_forwarding=udp_forwarding,
                certificate_id=certificate_id,
                meta=meta,
                domain_names=domain_names,
            ),
            "stream",
        )
        return _request("PUT", f"/nginx/streams/{id}", json_body=payload)


    @tool(description="Delete a stream by ID.")
    def npm_delete_stream(id: int) -> dict[str, Any]:
        return _delete("/nginx/streams", id)


    @tool(description="Enable a stream by ID. Not idempotent.")
    def npm_enable_stream(id: int) -> dict[str, Any]:
        return _toggle("/nginx/streams", id, "enable")


    @tool(description="Disable a stream by ID. Not idempotent.")
    def npm_disable_stream(id: int) -> dict[str, Any]:
        return _toggle("/nginx/streams", id, "disable")


    @tool(
        description=(
            "Get the audit log. expand accepts one relation or a list: user. "
            "Optionally limit and offset the returned entries client-side."
        )
    )
    def npm_get_audit_log(
        limit: int = 100,
        offset: int = 0,
        expand: AuditLogExpand | list[AuditLogExpand] | None = None,
    ) -> dict[str, Any]:
        if limit < 0:
            raise ValueError("limit must be zero or greater")
        if offset < 0:
            raise ValueError("offset must be zero or greater")
        result = _request("GET", "/audit-log", params=_expand_params(expand, {"user"}))
        if not result.get("ok"):
            return result
        data = result.get("data")
        if isinstance(data, list):
            sliced = data[offset:offset + limit]
            result["data"] = sliced
            result["pagination"] = {"limit": limit, "offset": offset, "returned": len(sliced), "total": len(data)}
        return result


    @tool(description="List NPM users. expand accepts one relation or a list: permissions.")
    def npm_list_users(
        expand: UserExpand | list[UserExpand] | None = None,
    ) -> dict[str, Any]:
        return _list("/users", expand, allowed_expand={"permissions"})


    @tool(description="Get an NPM user by ID. Pass 'me' for the authenticated user. expand accepts one relation or a list: permissions.")
    def npm_get_user(
        user_id: str = "me",
        expand: UserExpand | list[UserExpand] | None = None,
    ) -> dict[str, Any]:
        return _request(
            "GET",
            f"/users/{_validate_user_id(user_id)}",
            params=_expand_params(expand, {"permissions"}),
        )


    @tool(description="Create an NPM user. name, nickname and email are required; optionally roles, is_disabled, and an initial password via auth_secret (auth type 'password').")
    def npm_create_user(
        name: str,
        nickname: str,
        email: str,
        roles: list[str] | None = None,
        is_disabled: bool | None = None,
        auth_secret: str | None = None,
    ) -> dict[str, Any]:
        payload = _build_user_payload(
            name=name,
            nickname=nickname,
            email=email,
            roles=roles,
            is_disabled=is_disabled,
            auth_secret=auth_secret,
            require_core=True,
        )
        return _request("POST", "/users", json_body=payload)


    @tool(description="Update an NPM user by ID ('me' allowed) with explicit fields only: name, nickname, email, roles, is_disabled. Unspecified fields are preserved.")
    def npm_update_user(
        user_id: str = "me",
        name: str | None = None,
        nickname: str | None = None,
        email: str | None = None,
        roles: list[str] | None = None,
        is_disabled: bool | None = None,
    ) -> dict[str, Any]:
        uid = _validate_user_id(user_id)
        payload = _require_update_payload(
            _build_user_payload(
                name=name, nickname=nickname, email=email, roles=roles, is_disabled=is_disabled
            ),
            "user",
        )
        return _request("PUT", f"/users/{uid}", json_body=payload)


    @tool(description="Delete an NPM user by ID. Pass 'me' for the authenticated user.")
    def npm_delete_user(user_id: str) -> dict[str, Any]:
        return _request("DELETE", f"/users/{_validate_user_id(user_id)}")


    @tool(description="List global NPM settings. NPM mounts settings at the top-level /api/settings (not under /nginx); upstream exposes a single 'default-site' setting.")
    def npm_list_settings() -> dict[str, Any]:
        return _request("GET", "/settings")


    @tool(description="Get one global NPM setting by ID, e.g. 'default-site'.")
    def npm_get_setting(id: str = "default-site") -> dict[str, Any]:
        cleaned = id.strip()
        if not cleaned:
            raise ValueError("id must not be blank")
        return _request("GET", f"/settings/{cleaned}")


    @tool(description="Update a global setting (default 'default-site'). value: congratulations|404|444|redirect|html; redirect_domain for value=redirect; html for value=html. Unspecified fields are preserved.")
    def npm_update_setting(
        id: str = "default-site",
        value: SettingValue | None = None,
        redirect_domain: str | None = None,
        html: str | None = None,
    ) -> dict[str, Any]:
        cleaned = id.strip()
        if not cleaned:
            raise ValueError("id must not be blank")
        payload = _require_update_payload(
            _build_setting_payload(value=value, redirect_domain=redirect_domain, html=html),
            "setting",
        )
        return _request("PUT", f"/settings/{cleaned}", json_body=payload)

    return {
        "npm_config_status": npm_config_status,
        "npm_auth_status": npm_auth_status,
        "npm_list_proxy_hosts": npm_list_proxy_hosts,
        "npm_get_proxy_host": npm_get_proxy_host,
        "npm_create_proxy_host": npm_create_proxy_host,
        "npm_update_proxy_host": npm_update_proxy_host,
        "npm_delete_proxy_host": npm_delete_proxy_host,
        "npm_enable_proxy_host": npm_enable_proxy_host,
        "npm_disable_proxy_host": npm_disable_proxy_host,
        "npm_list_certificates": npm_list_certificates,
        "npm_get_certificate": npm_get_certificate,
        "npm_list_dns_providers": npm_list_dns_providers,
        "npm_test_http_challenge": npm_test_http_challenge,
        "npm_create_certificate": npm_create_certificate,
        "npm_renew_certificate": npm_renew_certificate,
        "npm_delete_certificate": npm_delete_certificate,
        "npm_list_access_lists": npm_list_access_lists,
        "npm_get_access_list": npm_get_access_list,
        "npm_create_access_list": npm_create_access_list,
        "npm_update_access_list": npm_update_access_list,
        "npm_delete_access_list": npm_delete_access_list,
        "npm_get_hosts_report": npm_get_hosts_report,
        "npm_list_redirection_hosts": npm_list_redirection_hosts,
        "npm_get_redirection_host": npm_get_redirection_host,
        "npm_create_redirection_host": npm_create_redirection_host,
        "npm_update_redirection_host": npm_update_redirection_host,
        "npm_delete_redirection_host": npm_delete_redirection_host,
        "npm_enable_redirection_host": npm_enable_redirection_host,
        "npm_disable_redirection_host": npm_disable_redirection_host,
        "npm_list_dead_hosts": npm_list_dead_hosts,
        "npm_get_dead_host": npm_get_dead_host,
        "npm_create_dead_host": npm_create_dead_host,
        "npm_update_dead_host": npm_update_dead_host,
        "npm_delete_dead_host": npm_delete_dead_host,
        "npm_enable_dead_host": npm_enable_dead_host,
        "npm_disable_dead_host": npm_disable_dead_host,
        "npm_list_streams": npm_list_streams,
        "npm_get_stream": npm_get_stream,
        "npm_create_stream": npm_create_stream,
        "npm_update_stream": npm_update_stream,
        "npm_delete_stream": npm_delete_stream,
        "npm_enable_stream": npm_enable_stream,
        "npm_disable_stream": npm_disable_stream,
        "npm_get_audit_log": npm_get_audit_log,
        "npm_list_users": npm_list_users,
        "npm_get_user": npm_get_user,
        "npm_create_user": npm_create_user,
        "npm_update_user": npm_update_user,
        "npm_delete_user": npm_delete_user,
        "npm_list_settings": npm_list_settings,
        "npm_get_setting": npm_get_setting,
        "npm_update_setting": npm_update_setting,
    }
