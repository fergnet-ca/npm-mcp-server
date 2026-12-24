# Access lists (basic auth + IP rules)

An access list protects one or more proxy hosts with HTTP basic auth
(`items`) and/or IP allow/deny rules (`clients`). API details:
`docs/API-REFERENCE.md` §7.

## Tools

| Tool | Use when |
|---|---|
| `npm_list_access_lists` | Survey lists; resolve an ID from name. `expand` accepts one relation or a list: `owner`, `items`, `clients` (`proxy_hosts` is get-only upstream). |
| `npm_get_access_list` | Inspect one list before updating (use `expand="items,clients"` or `expand=["items","clients","proxy_hosts"]` to see current entries). |
| `npm_create_access_list` | Create a list; only `name` is required. |
| `npm_update_access_list` | Change name/flags or replace items/clients. |
| `npm_delete_access_list` | Remove a list; hosts using it fall back to public (`access_list_id: 0`). |

## Required vs optional (create)

Required: `name` (1–255 chars).

Optional: `satisfy_any` (bool — allow if *either* basic auth or IP rules
match), `pass_auth` (bool — forward the Authorization header upstream),
`items` (`[{username, password}]`), `clients` (`[{address, directive}]`,
directive `allow`|`deny`, address IPv4/IPv6/CIDR or `"all"`).

## Safe update pattern — read the replace semantics carefully

1. `npm_get_access_list(id, expand="items,clients")` first.
2. `npm_update_access_list(id, ...)` with only what changes:
   - `name`, `satisfy_any`, `pass_auth` are patched **together and only when
     `name` is included**. To flip `satisfy_any` alone, resend `name` with
     its current value plus the new flag.
   - `items` — the supplied list replaces the existing one, **except** an
     item with an empty-string password keeps that username's current
     password. To add a user without touching others, resend all existing
     usernames with empty passwords plus the new one with its password.
   - `clients` — full replace: every supplied client replaces the set;
     clients with a blank `address` are skipped.
3. Passwords are **write-only**: responses return `password: ""` plus a
   `hint` (first char + asterisks). Never read a password back; you must
   know it at set time or keep it via the empty-password rule.
4. Usernames must not contain `:` or control characters (they become
   htpasswd lines).

## Common error modes

- Updating `satisfy_any`/`pass_auth` without `name` silently does nothing —
  the most common access-list bug.
- Forgetting that `items`/`clients` replace: a partial-looking update that
  omits existing users deletes them.
- Deleting a list referenced by hosts resets those hosts to public — verify
  with `npm_get_access_list(id, expand="proxy_hosts")` before deleting.
- `proxy_host_count` on list rows tells you how many hosts reference a list.