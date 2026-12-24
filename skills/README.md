# Bundled agent skills

Usage guidance for agents connected to this Nginx Proxy Manager MCP server.
These files ship inside the Docker image and are exposed to agents as MCP
resources: call `resources/list` to enumerate them, read `skill://index`
(this file) for the table below, then read the `skill://<domain>` resource
(e.g. `skill://proxy-hosts`) for the guidance relevant to the tools you are
about to call.

Read `docs/API-REFERENCE.md` for the underlying REST API: payload schemas,
required fields, update semantics, and the full gotcha list. The skills below
summarize the tool-level workflow; the API reference is authoritative.

## Index

| File | Domain | Tools covered |
|---|---|---|
| `proxy-hosts.md` | HTTP/HTTPS reverse proxies | `npm_list_proxy_hosts`, `npm_get_proxy_host`, `npm_create_proxy_host`, `npm_update_proxy_host`, `npm_delete_proxy_host`, `npm_enable_proxy_host`, `npm_disable_proxy_host` |
| `streams.md` | TCP/UDP stream forwarding | `npm_list_streams`, `npm_get_stream`, `npm_create_stream`, `npm_update_stream`, `npm_delete_stream`, `npm_enable_stream`, `npm_disable_stream` |
| `certificates.md` | TLS certificates (Let's Encrypt + custom) | `npm_list_certificates`, `npm_get_certificate`, `npm_create_certificate`, `npm_renew_certificate`, `npm_delete_certificate` |
| `access-lists.md` | Basic auth + IP allow/deny lists | `npm_list_access_lists`, `npm_get_access_list`, `npm_create_access_list`, `npm_update_access_list`, `npm_delete_access_list` |
| `users.md` | NPM user accounts and permissions | `npm_list_users`, `npm_get_user`, `npm_create_user`, `npm_update_user`, `npm_delete_user` |
| `settings.md` | Global NPM settings (default site) | `npm_list_settings`, `npm_get_setting`, `npm_update_setting` |
| `audit-logs.md` | Change history and reports | `npm_get_audit_log`, `npm_get_hosts_report` |

Tool names not yet implemented by a given server version are noted in the
relevant file; the API endpoint they wrap is documented either way.

## Conventions used across the skills

- **List before you act.** Resolve IDs with the list tools; never guess IDs.
- **Partial updates are safe.** Update tools send only the fields you pass;
  NPM patches only those columns, so unspecified fields are preserved.
  Do not re-send unchanged fields you are unsure about.
- **Replace-all fields are not safe.** `locations` on proxy hosts and
  `items`/`clients` on access lists replace the whole set — read the current
  values first and merge deliberately.
- **Verify writes.** After create/update/enable/disable, re-fetch the object
  and check `enabled`, `certificate_id`, and `meta.nginx_online`.
- **Errors are structured.** Tool results include `status_code` and a
  `response_preview` of the NPM error body; read it before retrying.