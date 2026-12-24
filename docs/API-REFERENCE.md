# Nginx Proxy Manager REST API Reference

Complete reference for the NPM REST API as implemented by the official
`NginxProxyManager/nginx-proxy-manager` backend (verified against the
`develop` branch source: `backend/schema/swagger.json`, `backend/routes/*`,
`backend/schema/paths/*`, `backend/schema/components/*`, and
`backend/internal/*`).

All endpoints are relative to the NPM base URL, e.g.
`https://<npm-host>/api`. The server also serves an OpenAPI 3.1 document at
`GET /api/schema` — the files under `backend/schema/` in the upstream repo are
the authoritative source for every payload shape below.

> Scope note: this document describes the upstream NPM 2.x API. Field names and
> required lists come from the upstream JSON schemas, not from any single MCP
> client implementation.

---

## 1. Authentication

### POST /api/tokens — log in

Request (JSON):

| Field | Type | Required | Notes |
|---|---|---|---|
| `identity` | string | yes | User email (matched case-insensitively after trim) |
| `secret` | string | yes | Password |
| `scope` | string | no | Only `"user"` is accepted by the schema; default `"user"` |
| `expiry` | string | no | Duration expression; default `"1d"` (accepted by the backend even though the published schema omits it) |

Responses:

- `200` success: `{"token": "<JWT>", "expires": "<ISO-8601 UTC>"}`
- `200` when the user has 2FA enabled: `{"requires_2fa": true, "challenge_token": "<JWT, 5 minute TTL>"}`
- `400/401/403`: invalid credentials. The backend deliberately runs the same
  bcrypt check (including a dummy check for unknown/disabled/passwordless
  accounts) so error timing does not reveal which emails exist.

The endpoint is rate limited per IP and globally (login rate limiter).

### POST /api/tokens/2fa — complete a 2FA login

Request: `{"challenge_token": "<from POST /tokens>", "code": "<6-8 digit TOTP>"}`
(both required). Response: `{"token": "<JWT>", "expires": "<ISO>"}`.

Clients that do not support 2FA should use a dedicated NPM user without 2FA
rather than failing on `requires_2fa`.

### GET /api/tokens — refresh a token

Requires an existing valid `Authorization: Bearer <jwt>`. Optional query
parameters `expiry` (default `1d`) and `scope` (only honored when the current
token has the `admin` scope). Returns a fresh `{token, expires}`.

### Using the token

Every endpoint except `POST /api/tokens`, `POST /api/tokens/2fa`, and the
health check requires:

```
Authorization: Bearer <token>
```

Tokens are JWTs. Default lifetime is 1 day. On `401`, refresh (re-POST
credentials or GET /api/tokens) and retry once. The `expires` field of the
login response is the reliable expiry — prefer it over a hardcoded TTL.

### Health / version (no auth)

- `GET /api` → `{"status": "OK", "setup": <bool>, "version": {"major", "minor", "revision"}}`
- `GET /api/version/check` → update-available information.

---

## 2. Proxy hosts — `/api/nginx/proxy-hosts`

### GET /api/nginx/proxy-hosts

Query parameters:

- `expand` — comma-separated relation expansion. Valid values: `owner`,
  `certificate`, `access_list` (nested graph syntax such as
  `access_list.[clients,items]` is supported by the backend's Objection
  graph fetcher).
- `query` — free-text search, matched against `domain_names` (LIKE `%q%`).

Returns an array of proxy host objects, ordered by `domain_names` ASC.
Non-admin users only see hosts per their permissions visibility.

### POST /api/nginx/proxy-hosts

Required: `domain_names`, `forward_scheme`, `forward_host`, `forward_port`.

| Field | Type | Required | Semantics |
|---|---|---|---|
| `domain_names` | string[] | yes | 1–100 entries, unique. Each entry must not contain whitespace or `& \| @!#%^();:/\}{=+?<>,~`'"` characters. Checked against all existing hosts (proxy/redirection/dead/stream) — a taken hostname is a `ValidationError` (`"<host> is already in use"`). |
| `forward_scheme` | `"http" \| "https"` | yes | Upstream protocol. |
| `forward_host` | string | yes | Upstream IP/hostname, 1–255 chars. Pattern excludes whitespace and `;{}"'#\$` (an optional trailing `/<path>` segment is allowed). |
| `forward_port` | int | yes | 1–65535. |
| `certificate_id` | int ≥ 0 or `"new"` | no | `0` = none. `"new"` makes NPM request a quick Let's Encrypt certificate for `domain_names` in the same request (see gotchas). |
| `access_list_id` | int ≥ 0 | no | `0` = public. |
| `ssl_forced`, `hsts_enabled`, `hsts_subdomains`, `http2_support`, `block_exploits`, `caching_enabled`, `allow_websocket_upgrade`, `trust_forwarded_proto` | bool | no | Feature toggles. SSL/HSTS toggles are cleaned (zeroed) when no certificate is attached — see gotchas. |
| `advanced_config` | string | no | Raw nginx directives appended to the server block. Defaults to `""`. Gated by user permission (`assertAdvancedConfigAllowed`). |
| `meta` | object | no | Free-form metadata (NPM stores `nginx_online`/`nginx_err` here). |
| `locations` | object[] | no | Per-path overrides; **replaces the entire set** on update. Each item: required `path`, `forward_scheme`, `forward_host`, `forward_port`; optional `id`, `forward_path`, `advanced_config`, `access_list_id`. `path` may use nginx modifiers `=`, `~`, `~*`, `^~` (prefix with a space, e.g. `"^~ /api"`). |
| `enabled` | bool | no | Defaults to true on create. |

Response `201`: full proxy host object (re-fetched with `certificate`,
`owner`, `access_list.[clients,items]` expanded), then nginx is configured and
reloaded, and an audit-log entry (`action: "created"`,
`object_type: "proxy-host"`) is written.

### GET /api/nginx/proxy-hosts/{hostID}

Optional `expand` (same values as list). `404`-style error when the ID does
not exist.

### PUT /api/nginx/proxy-hosts/{hostID}

**Partial update.** The schema requires at least one property
(`minProperties: 1`), rejects unknown properties (`additionalProperties:
false`), and every field is optional. The backend loads the existing row and
patches only the columns present in the request (Objection `.patch()`), so
**unspecified fields are preserved**.

Verification trail: `backend/internal/proxy-host.js` `update()` →
`proxyHostModel.query().where({id}).patch(thisData)`.

Exceptions to the "partial" rule:

- `locations` — supplying the array replaces the whole set (no merge).
- `certificate_id: "new"` — triggers quick-certificate creation, then updates
  the host with the new certificate ID.
- `ssl_forced`/`hsts_*`/`http2_support` are run through
  `cleanSslHstsData(data, row)`: without a certificate attached they can be
  zeroed even if you sent them.
- Domain names are re-checked for uniqueness against other hosts.

Response `200`: updated object (nginx reconfigured only when the host is
enabled); audit log `action: "updated"`.

### DELETE /api/nginx/proxy-hosts/{hostID}

Soft delete (`is_deleted = 1`), nginx config removed, nginx reloaded, audit
log `action: "deleted"`. Returns `true`.

### POST /api/nginx/proxy-hosts/{hostID}/enable | /disable

Toggles `enabled`. Idempotency guard: enabling an already-enabled host (or
disabling an already-disabled one) returns a `ValidationError`
(`"Host is already enabled"` / `"Host is already disabled"`). Enable
regenerates config; disable removes it. Audit logs `enabled`/`disabled`.

### GET /api/nginx/proxy-hosts/{hostID}/logs

Query `type=access|error` (default `access`). Returns
`{"logs": "<last 1000 lines>"}` read from
`/data/logs/proxy-host-<id>_<type>.log`.

---

## 3. Redirection hosts — `/api/nginx/redirection-hosts`

Same CRUD shape as proxy hosts (list/get/PUT/DELETE + enable/disable +
`expand=owner,certificate`).

POST required: `domain_names`, `forward_scheme`, `forward_http_code`,
`forward_domain_name`.

| Field | Type | Required | Semantics |
|---|---|---|---|
| `domain_names` | string[] | yes | As above. |
| `forward_scheme` | `"auto" \| "http" \| "https"` | yes | Target protocol; `auto` keeps the incoming scheme. |
| `forward_http_code` | int | yes | 300–308 (301/302 typical). |
| `forward_domain_name` | string | yes | Target hostname (no whitespace/`;"'#\$` chars). |
| `preserve_path` | bool | no | Append the original request path to the redirect target. |
| `certificate_id` | int ≥ 0 or `"new"` | no | `0` = none. |
| `ssl_forced`, `hsts_enabled`, `hsts_subdomains`, `http2_support`, `block_exploits` | bool | no | As above. |
| `advanced_config` | string | no | As above. |
| `meta` | object | no | As above. |

PUT: partial update, `minProperties: 1`, same patch semantics as proxy hosts.

---

## 4. Dead (404) hosts — `/api/nginx/dead-hosts`

Same CRUD shape. POST required: `domain_names` only.

Optional: `certificate_id` (int ≥ 0 or `"new"`), `ssl_forced`, `hsts_enabled`,
`hsts_subdomains`, `http2_support`, `advanced_config`, `meta`.

PUT: partial update, `minProperties: 1`.

---

## 5. Streams (TCP/UDP) — `/api/nginx/streams`

> Note: the path is `/api/nginx/streams` (under the nginx group), not
> `/api/streams`.

Same CRUD shape (list/get/PUT/DELETE + enable/disable; `expand=owner,certificate`).

POST required: `incoming_port`, `forwarding_host`, `forwarding_port`.

| Field | Type | Required | Semantics |
|---|---|---|---|
| `incoming_port` | int | yes | 1–65535. Port NPM listens on. Must be unique across streams and not collide with other listeners. |
| `forwarding_host` | string | yes | Target domain name, IPv4, or IPv6. |
| `forwarding_port` | int | yes | 1–65535. |
| `tcp_forwarding` | bool | no | Forward TCP (default true in practice). |
| `udp_forwarding` | bool | no | Forward UDP. |
| `certificate_id` | int ≥ 0 | no | TLS for the incoming stream (`0` = none). |
| `meta` | object | no | Free-form. |
| `domain_names` | string[] | no | Accepted by the create schema (SNI-style naming); see the upstream `paths/nginx/streams/post.json`. |

PUT: partial update, `minProperties: 1`, same patch semantics.

---

## 6. Certificates — `/api/nginx/certificates`

### GET /api/nginx/certificates

Optional `expand=owner,proxy_hosts,redirection_hosts,dead_hosts,streams`
(comma-separated; the backend rejects unknown relations with a `500`),
`query` search.

### POST /api/nginx/certificates

Schema-required: `provider` only — but `provider: "letsencrypt"` without
`domain_names` fails validation (`400 {"error": {"code": 400, "message": "Domains are invalid"}}`).

| Field | Type | Required | Semantics |
|---|---|---|---|
| `provider` | `"letsencrypt" \| "other"` | yes | `other` = bring your own certificate/key. |
| `domain_names` | string[] | for letsencrypt | 1–100, unique, same character rules. |
| `nice_name` | string | no | Display name. |
| `meta.certificate` | string | for `other` | PEM certificate. |
| `meta.certificate_key` | string | for `other` | PEM private key. |
| `meta.dns_challenge` | bool | no | Use DNS-01 instead of HTTP-01. |
| `meta.dns_provider` | string | for DNS-01 | Provider ID — must be one from `GET /api/nginx/certificates/dns-providers` (the acme DNS plugin list; each entry: `{id, name, credentials}` describing required credential env var names). |
| `meta.dns_provider_credentials` | string | no | Credential file content for the DNS provider. |
| `meta.propagation_seconds` | int ≥ 0 | no | DNS propagation wait. |
| `meta.key_type` | `"rsa" \| "ecdsa"` | no | Default `rsa`. |

Response `201`: certificate object including `expires_on` (read-only),
`meta.letsencrypt_certificate` (cn/issuer/dates). Creation is synchronous and
can take a while (the route sets a 15-minute request timeout) — Let's Encrypt
must be able to reach the domain (HTTP-01) or the DNS provider must work
(DNS-01).

### GET /api/nginx/certificates/{certID} — optional `expand` (same relations as the list).

### POST /api/nginx/certificates/{certID}/renew

Force renewal now (letsencrypt only). 15-minute timeout; returns the updated
certificate object.

### DELETE /api/nginx/certificates/{certID}

Returns `true`. Hosts referencing the certificate keep their (now dangling)
`certificate_id` until updated.

### GET /api/nginx/certificates/{certID}/download

Downloads the certificate (and key) as a file.

### POST /api/nginx/certificates/{certID}/upload — multipart

Form fields `certificate` and `certificate_key` (both required), optional
`intermediate_certificate`. Replaces the PEM material of an existing
certificate.

### POST /api/nginx/certificates/validate — multipart

Same form fields; validates a certificate/key pair without saving
(`{"error": "No files were uploaded"}` on missing files).

### GET /api/nginx/certificates/dns-providers

Returns `[{id, name, credentials}]` sorted by name. Requires a logged-in
user token.

### POST /api/nginx/certificates/test-http

Body `{"domains": ["example.com", ...]}`. Checks whether the domains are
currently reachable for an HTTP-01 challenge without changing anything
(60-second timeout). Useful before creating a certificate.

There is **no PUT** for certificates — change a certificate by renewing,
uploading, or creating a new one.

---

## 7. Access lists — `/api/nginx/access-lists`

### GET /api/nginx/access-lists

Optional `expand=owner,items,clients`; `query` searches `name`.
`proxy_hosts` is **get-only** upstream (the list query's allowGraph rejects
it with a `500`). Every row includes `proxy_host_count`.

### POST /api/nginx/access-lists

Required: `name` (1–255 chars). Optional: `satisfy_any` (bool — allow when
*either* basic-auth or IP rules match), `pass_auth` (bool — forward the
Authorization header upstream), `items` (basic-auth users), `clients` (IP
rules).

- `items[]`: `{username, password}`. Username must not contain `:` or control
  characters (it goes into an htpasswd line). Passwords are hashed with
  `openssl passwd -apr1` into `/data/access/<list-id>`.
- `clients[]`: `{address, directive}` where `directive` is `"allow"|"deny"`
  and `address` is IPv4/IPv6, CIDR, or `"all"`.

### GET /api/nginx/access-lists/{listID} — optional `expand=owner,items,clients,proxy_hosts`.

Item passwords are **masked in every response**: `password` is `""` and a
`hint` field shows the first character plus asterisks. Never treat the
returned password as the real one.

### PUT /api/nginx/access-lists/{listID}

`minProperties: 1`, `additionalProperties: false`. Semantics
(verified in `backend/internal/access-list.js` `update()`):

- `name`, `satisfy_any`, `pass_auth` are patched **together, and only when
  `name` is present** — sending `satisfy_any` alone is silently ignored.
  Always include `name` when changing these flags.
- `items` — full replace semantics with one exception: an item with an
  **empty password keeps that username's existing password**; all other
  existing items are deleted and the supplied ones inserted.
- `clients` — full replace: all existing clients deleted, supplied ones
  inserted (clients with a falsy `address` are skipped).
- Affected proxy hosts (direct references and references inside `locations`)
  get regenerated configs and nginx is reloaded.

### DELETE /api/nginx/access-lists/{listID}

Soft delete; referencing proxy hosts are reset to `access_list_id: 0`
(including locations), configs regenerated, htpasswd file removed, audit
log `deleted`. Returns `true`.

---

## 8. Users — `/api/users`

All user endpoints require a valid token; writes generally require the
`admin` role.

### GET /api/users

Optional `expand=permissions`, `query`.

### POST /api/users

Required: `name`, `nickname`, `email`. Optional: `roles` (string array, e.g.
`["admin"]`), `is_disabled` (bool), `auth` (`{"type": "password",
"secret": "<password>"}` — sets the initial password; without it the account
is passwordless until set). In setup mode (fresh install) the first user is
forced admin.

### GET /api/users/{userID} — `userID` may be `"me"`. Optional `expand=permissions`.

### PUT /api/users/{userID}

Partial update of `name`, `nickname`, `email`, `roles`, `is_disabled`
(`minProperties: 1`, `additionalProperties: false`). Password changes go
through the auth endpoint below, not here.

### PUT /api/users/{userID}/auth

Set/change the password (`{"type": "password", "secret": "..."}`).

### PUT /api/users/{userID}/permissions

Body: `visibility` (`"all"|"user"`) plus per-resource access levels
`proxy_hosts`, `redirection_hosts`, `dead_hosts`, `streams`, `access_lists`,
`certificates` — each `"manage"|"view"|"hidden"` — plus optional
`meta.proxy_host_ids` (list of specific host IDs when visibility is
`user`). Returns `true`.

### POST /api/users/{userID}/login

"Log in as" another user — returns a token scoped to that user.

### 2FA endpoints

- `POST /api/users/{userID}/2fa` — start setup, returns QR/TOTP URL.
- `GET /api/users/{userID}/2fa` — status.
- `POST /api/users/{userID}/2fa/enable` — `{"code": "<TOTP>"}` verifies and enables.
- `POST /api/users/{userID}/2fa/backup-codes` — `{"code": "<TOTP>"}` regenerates backup codes.
- `DELETE /api/users/{userID}/2fa?code=<TOTP>` — disable.

### DELETE /api/users/{userID}

Soft delete. `DELETE /api/users` (delete *all*) only works in CI mode
(`DEBUG=true` and `CI=true` env).

User object fields: `id`, `created_on`, `modified_on`, `is_disabled`,
`email`, `name`, `nickname`, `avatar` (gravatar URL, no scheme), `roles`,
and `permissions` when expanded.

---

## 9. Settings — `/api/settings`

### GET /api/settings — list all settings.

### GET /api/settings/{settingID}

The only setting ID in the upstream schema enum is **`default-site`** — what
NPM serves when nginx is hit with an unknown host.

### PUT /api/settings/{settingID}

Admin scope. `minProperties: 1`, `additionalProperties: false`.

| Field | Type | Semantics |
|---|---|---|
| `value` | `"congratulations" \| "404" \| "444" \| "redirect" \| "html"` | Default-site behavior. |
| `meta.redirect` | string | Redirect target when `value: "redirect"`. |
| `meta.html` | string | HTML body when `value: "html"`. |

Setting object: `{id, name, description, value, meta}`.

---

## 10. Audit log — `/api/audit-log`

- `GET /api/audit-log` — optional `expand=user`, `query`. Returns all entries
  (newest first in practice); **no server-side limit/offset parameters** —
  paginate client-side.
- `GET /api/audit-log/{eventID}` — single entry, optional `expand=user`.

Entry object: `{id, user_id, created_on, action, object_type, object_id,
meta}`. `action` ∈ `created|updated|deleted|enabled|disabled|login` (per
internal writers); `object_type` ∈ `proxy-host|redirection-host|dead-host|
stream|certificate|access-list|user|setting` etc.; `meta` snapshots the
submitted payload (access-list item passwords masked).

---

## 11. Logs viewer — `/api/logs`

- `GET /api/logs/sources` — available log sources for the viewer.
- `GET /api/logs/tail` — required `type` ∈ `system|letsencrypt|host`;
  optional `host_type` ∈ `proxy|redirection|dead|stream`, `host_id` (≥1),
  `channel` ∈ `access|error`, `lines` (1–1000), `level` ∈
  `INFO|WARN|ERROR|DEBUG|SUCCESS|FATAL|COMPLETE`, `search` (≤200 chars).

---

## 12. Reports — `/api/reports/hosts`

`GET /api/reports/hosts` → counts of proxy hosts, redirection hosts, dead
hosts, and streams visible to the token's user (permission-scoped).

---

## 13. Cross-cutting gotchas

1. **Unknown fields are rejected.** Every create/update schema sets
   `additionalProperties: false` — typos in field names fail with 400, they
   are not ignored.
2. **PUT is partial, not full-replace** (host resources, users, settings):
   only supplied columns are patched. The exceptions are `locations`
   (replace-all), access-list `items`/`clients` (replace-all with the
   empty-password-keeps exception), and access-list `satisfy_any`/`pass_auth`
   (applied only when `name` is also sent).
3. **`certificate_id: "new"`** on a host create/update makes NPM issue a quick
   Let's Encrypt certificate inline; the request then blocks on certbot
   (use a long client timeout).
4. **SSL/HSTS flags without a certificate get cleaned** (`cleanSslHstsData`):
   `ssl_forced`, `hsts_enabled`, `hsts_subdomains`, `http2_support` can be
   zeroed when the host has no certificate attached. Attach the certificate
   in the same request.
5. **Domain uniqueness** is enforced across proxy, redirection, dead hosts and
   streams at create/update time (`"<hostname> is already in use"`).
6. **enable/disable are not idempotent** — toggling the current state returns
   a validation error, not a no-op.
7. **Deletes are soft** (`is_deleted = 1`); IDs are never reused reliably —
   do not assume a deleted ID disappears from all listings immediately for
   audit purposes.
8. **Access-list passwords are write-only**: responses mask them
   (`password: ""`, `hint: "a****"`). To "keep" a user's password on update,
   send the item with an empty password.
9. **Certificates cannot be PUT** — renew, upload, or recreate instead.
10. **Rate limiting on login**: repeated `POST /api/tokens` failures are
    throttled per IP; cache the token and refresh near expiry (use the
    `expires` field, minus a safety margin) instead of logging in per call.
11. **Permission scoping**: non-admin tokens only see/modify resources
    permitted by `visibility`/per-resource levels; some endpoints (users
    writes, settings) require `admin`.
12. **nginx reloads happen server-side** after most mutations; a `meta.
    nginx_online: false` / `nginx_err` on a host row means the last
    configure step failed — check the audit log and host config.

---

## 14. Source index (upstream repo, `develop` branch)

| Area | File |
|---|---|
| Route map + health | `backend/routes/main.js` |
| OpenAPI paths | `backend/schema/swagger.json`, `backend/schema/paths/**` |
| Object schemas | `backend/schema/components/*.json`, `backend/schema/common.json` |
| Token logic | `backend/internal/token.js`, `backend/routes/tokens.js` |
| Proxy host logic | `backend/internal/proxy-host.js`, `backend/routes/nginx/proxy_hosts.js` |
| Access list logic | `backend/internal/access-list.js`, `backend/routes/nginx/access_lists.js` |
| Certificate logic | `backend/internal/certificate.js`, `backend/routes/nginx/certificates.js`, `backend/certbot/dns-plugins.json` |
| User logic | `backend/internal/user.js`, `backend/routes/users.js`, `backend/internal/2fa.js` |
| Settings logic | `backend/internal/setting.js`, `backend/routes/settings.js` |
| Audit log | `backend/internal/audit-log.js`, `backend/routes/audit-log.js` |
| Log viewer | `backend/internal/log-viewer.js`, `backend/routes/logs.js` |
| Reports | `backend/internal/report.js`, `backend/routes/reports.js` |