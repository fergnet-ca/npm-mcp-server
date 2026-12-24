# Proxy hosts (HTTP/HTTPS reverse proxies)

A proxy host forwards `https?://<domain>` traffic to an upstream
`forward_scheme://forward_host:forward_port`. This is the primary NPM
resource. API details: `docs/API-REFERENCE.md` §2.

## Tools

| Tool | Use when |
|---|---|
| `npm_list_proxy_hosts` | Survey existing hosts; resolve an ID from a domain name. `expand` accepts one relation or a list: `owner`, `certificate`, `access_list`. |
| `npm_get_proxy_host` | Inspect one host by ID before updating or deleting. Same `expand` relations as the list tool. |
| `npm_create_proxy_host` | Add a new domain → upstream mapping. |
| `npm_update_proxy_host` | Change fields on an existing host (partial update). |
| `npm_delete_proxy_host` | Remove a host (soft delete; frees its domain names). |
| `npm_enable_proxy_host` / `npm_disable_proxy_host` | Toggle without deleting. Not idempotent: toggling the current state errors. |

## Required vs optional (create)

Required: `domain_names` (array), `forward_scheme` (`http`|`https`),
`forward_host`, `forward_port` (1–65535).

Optional: `certificate_id`, `access_list_id` (0 = public), `ssl_forced`,
`hsts_enabled`, `hsts_subdomains`, `http2_support`, `block_exploits`,
`caching_enabled`, `allow_websocket_upgrade`, `trust_forwarded_proto`,
`advanced_config`, and `locations`.

## Safe update pattern

1. `npm_get_proxy_host(id)` and note the current values.
2. `npm_update_proxy_host(id, ...)` passing **only** the fields you intend to
   change. Unspecified fields are preserved by NPM — do not round-trip the
   whole object unless you want to overwrite it.
3. Exceptions that replace instead of patch:
   - `locations` — the array replaces all existing locations. To add one
     path, resend the full set including the old entries.
   - `certificate_id: "new"` — NPM issues a quick Let's Encrypt certificate
     for the host's domains inline; the call blocks until the cert exists.
4. SSL flags (`ssl_forced`, `hsts_*`, `http2_support`) are only meaningful
   with a certificate attached; NPM cleans them when `certificate_id` is 0.
   Set the certificate and the flags in the same update.
5. Re-fetch to verify: `enabled`, `certificate_id`, `meta.nginx_online`.

## Common error modes

- `"<hostname> is already in use"` — the domain is taken by another host
  (proxy, redirection, dead, or stream). List and pick another resource type.
- `400` validation errors — unknown field names are rejected (schemas use
  `additionalProperties: false`); check spelling against the API reference.
- `"Host is already enabled/disabled"` — the toggle endpoint is not
  idempotent; check state first.
- `meta.nginx_online: false` with `nginx_err` — nginx config generation
  failed; inspect `advanced_config`/`locations` for syntax errors.
- Domain character rules: no whitespace and no `& | @!#%^();:/\}{=+?<>,~`'"`
  characters in `domain_names` entries.