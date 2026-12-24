# Settings (global configuration)

NPM exposes one settings resource: the **default site** — what nginx serves
for requests that match no proxy/redirection/dead host and no stream.
API details: `docs/API-REFERENCE.md` §9.

## Tools

| Tool | Use when |
|---|---|
| `npm_list_settings` | Confirm the setting IDs and current values. |
| `npm_get_setting` | Read one setting (`default-site`). |
| `npm_update_setting` | Change the default-site behavior (admin scope). |

## Fields (update)

At least one property is required; unknown properties are rejected.

| Field | Type | Semantics |
|---|---|---|
| `value` | `congratulations` \| `404` \| `444` \| `redirect` \| `html` | Default-site behavior. `444` closes the connection without a response. |
| `meta.redirect` | string | Redirect target when `value` is `redirect`. |
| `meta.html` | string | HTML body when `value` is `html`. |

## Safe update pattern

1. `npm_get_setting("default-site")` and note the current `value`/`meta`.
2. Send only the fields you change — but note `value` and `meta` are
   independent: switching to `redirect` without setting `meta.redirect`
   leaves an empty target.
3. Verify with a re-fetch, then request an unknown hostname through nginx
   to confirm the behavior change took effect.

## Common error modes

- `400` on unknown setting IDs — only `default-site` exists in the schema.
- Sending `meta` without `value` (or vice versa) is allowed, but the
  combination must make sense (`redirect` needs `meta.redirect`).
- Non-admin tokens are rejected on writes.