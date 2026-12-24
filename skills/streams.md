# Streams (TCP/UDP forwarding)

A stream forwards a raw TCP/UDP port (`incoming_port`) on the NPM host to
`forwarding_host:forwarding_port`. Use for non-HTTP services: databases,
game servers, MQTT, SMTP relays. API details: `docs/API-REFERENCE.md` §5.
Note the API path is `/api/nginx/streams`.

## Tools

| Tool | Use when |
|---|---|
| `npm_list_streams` | Survey streams; resolve an ID from `incoming_port`. `expand` accepts one relation or a list: `owner`, `certificate`. |
| `npm_get_stream` | Inspect one stream before updating. Same `expand` relations as the list tool. |
| `npm_create_stream` | Add a TCP/UDP forward. |
| `npm_update_stream` | Change fields (partial update). |
| `npm_delete_stream` | Remove a stream. |
| `npm_enable_stream` / `npm_disable_stream` | Toggle; not idempotent. |

(If the server version predates the parity release, stream tools may be
absent; there is no generic raw-API fallback anymore — the missing operation
needs a dedicated typed tool.)

## Required vs optional (create)

Required: `incoming_port` (1–65535), `forwarding_host` (domain, IPv4, or
IPv6), `forwarding_port` (1–65535).

Optional: `tcp_forwarding` (default true), `udp_forwarding` (default false),
`certificate_id` (0 = none; TLS on the incoming stream), `meta`,
`domain_names`.

## Safe update pattern

1. `npm_get_stream(id)` first; note `incoming_port`, forwarding flags, and
   `certificate_id`.
2. `npm_update_stream(id, ...)` with only the changed fields — NPM patches
   only supplied columns.
3. Changing `incoming_port` re-binds the nginx stream listener; verify with
   a re-fetch and, if needed, a connection test from the client side.
4. Enabling both `tcp_forwarding` and `udp_forwarding` on one port creates
   two listeners; only do this deliberately.

## Common error modes

- Port collision with an existing stream or another listener — NPM rejects
  the duplicate `incoming_port`.
- `"Stream is already enabled/disabled"` on toggle endpoints — check state
  first.
- `forwarding_host` must be a valid domain/IPv4/IPv6 string; IPs with
  leading-zero octets or hostnames with underscores fail validation.
- A `certificate_id` pointing at a deleted certificate leaves the stream
  with a dangling reference; re-point it to a valid certificate or 0.