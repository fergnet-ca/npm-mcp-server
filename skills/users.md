# Users (accounts, roles, permissions)

NPM user accounts control who can see and change hosts. Writes require an
admin token. API details: `docs/API-REFERENCE.md` §8.

## Tools

| Tool | Use when |
|---|---|
| `npm_list_users` | Survey accounts; resolve an ID. Supports `expand=permissions`. |
| `npm_get_user` | Inspect one account (use `expand=permissions` for access levels). |
| `npm_create_user` | Add an account. |
| `npm_update_user` | Change name/nickname/email/roles/is_disabled. |
| `npm_delete_user` | Remove an account (soft delete). |

Password changes, permissions, and 2FA are separate API operations
(`PUT /users/{id}/auth`, `PUT /users/{id}/permissions`,
`/users/{id}/2fa*`, `POST /users/{id}/login`). The GET-side reads are
covered by `npm_get_user` (the generic `npm_get` raw tool was removed in
issue #2); the write operations have no dedicated tool yet — if one is
needed, add a typed tool rather than a raw route.

## Required vs optional (create)

Required: `name`, `nickname`, `email` (email is the login identity).

Optional: `roles` (e.g. `["admin"]`), `is_disabled` (bool), `auth`
(`{"type": "password", "secret": "..."}` — sets the initial password; an
account created without it is passwordless until set).

## Safe update pattern

1. `npm_get_user(id, expand="permissions")` first.
2. `npm_update_user(id, ...)` with only changed fields — NPM patches only
   supplied columns; `roles` and `is_disabled` are independent of each other.
3. Do not send the password through `npm_update_user`; use the auth endpoint.
4. Permissions are a separate object: `visibility` (`all`|`user`) plus
   per-resource levels (`proxy_hosts`, `redirection_hosts`, `dead_hosts`,
   `streams`, `access_lists`, `certificates`) each `manage`|`view`|`hidden`,
   and `meta.proxy_host_ids` for per-host scoping.
5. Verify with a re-fetch; disabled users cannot log in (and their tokens
   stop working at the next auth check).

## Common error modes

- Creating a user with a duplicate email — email is the identity key.
- Forgetting `nickname`: it is required by the schema even though the UI
  treats it as optional-looking.
- Updating `satisfy`-style flags that belong to access lists, not users —
  check the API reference section for the resource you mean.
- 2FA-enabled accounts: `POST /api/tokens` returns
  `{"requires_2fa": true, "challenge_token": ...}` instead of a token;
  complete with `POST /api/tokens/2fa` + the TOTP code, or use a dedicated
  automation account without 2FA.