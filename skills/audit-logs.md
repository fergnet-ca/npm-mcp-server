# Audit logs and reports

Read-only observability tools: what changed, who changed it, and how many
resources exist. API details: `docs/API-REFERENCE.md` §10 and §12.

## Tools

| Tool | Use when |
|---|---|
| `npm_get_audit_log` | Review recent changes (`limit`/`offset` paginate client-side; `expand="user"` adds the acting user to each entry). |
| `npm_get_hosts_report` | Count proxy/redirection/dead/stream hosts for the token's visibility. |

The raw API also exposes `GET /api/audit-log/{id}` (single entry),
`GET /api/logs/sources` and `GET /api/logs/tail` (system/letsencrypt/host
log tails with filtering). None has a dedicated tool yet (the generic `npm_get`
raw tool was removed in issue #2); add typed tools if these become needed.

## Audit entry semantics

Each entry: `{id, user_id, created_on, action, object_type, object_id, meta}`.

- `action`: `created`, `updated`, `deleted`, `enabled`, `disabled`, `login`.
- `object_type`: `proxy-host`, `redirection-host`, `dead-host`, `stream`,
  `certificate`, `access-list`, `user`, `setting`.
- `meta`: snapshot of the submitted payload — for access lists, item
  passwords are masked. Treat `meta` as the change diff for that operation.

## Safe patterns

1. To answer "what changed host X?", filter by `object_type` + `object_id`
   client-side; the endpoint returns the full log.
2. Reports are permission-scoped: a non-admin token counts only the hosts
   it can see — do not treat report counts as global totals without an
   admin token.
3. Log tails (`/api/logs/tail`) are bounded (max 1000 lines); use
   `level`/`search` filters server-side rather than pulling everything.

## Common error modes

- Assuming server-side pagination on `/api/audit-log` — there is none;
  `limit`/`offset` in the MCP tool are applied after the full fetch.
- Reading masked access-list passwords from audit `meta` — they are empty
  with a `hint`, same as live list responses.
- `401` on log endpoints with an expired token — refresh and retry once.