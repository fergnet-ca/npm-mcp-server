# Certificates (TLS)

Certificates provide TLS for proxy/redirection/dead hosts and streams.
Two providers: `letsencrypt` (issued and auto-renewed by NPM) and `other`
(upload your own PEM cert + key). API details: `docs/API-REFERENCE.md` §6.

## Tools

| Tool | Use when |
|---|---|
| `npm_list_certificates` | Survey certificates and expiry (`expires_on`); resolve an ID. `expand` accepts one relation or a list: `owner`, `proxy_hosts`, `redirection_hosts`, `dead_hosts`, `streams`. |
| `npm_get_certificate` | Inspect one certificate (domains, provider, meta, expiry). Same `expand` relations as the list tool. |
| `npm_create_certificate` | Issue a new Let's Encrypt cert or upload a custom one. |
| `npm_renew_certificate` | Force an immediate renewal of a Let's Encrypt cert. |
| `npm_delete_certificate` | Remove a certificate. |

## Required vs optional (create)

Schema-required: `provider` (`letsencrypt`|`other`).

- `letsencrypt`: supply `domain_names` (1–100, unique). Optional `nice_name`,
  and `meta` keys `dns_challenge` (bool), `dns_provider` (ID from the
  DNS-providers endpoint), `dns_provider_credentials`, `propagation_seconds`
  (int ≥ 0), `key_type` (`rsa`|`ecdsa`, default `rsa`).
- `other`: supply `meta.certificate` and `meta.certificate_key` (PEM
  strings). DNS keys are not valid for this provider.

There is **no update tool**: change a certificate by renewing (LE),
re-creating, or deleting and re-uploading.

## Safe patterns

1. Before issuing, check reachability: the HTTP-01 challenge requires the
   domain to resolve to the NPM host and port 80 to be open (the API also
   exposes a test-http endpoint). For firewalled or internal-only domains,
   use DNS-01 with the right `dns_provider`.
2. Creation is synchronous and can take minutes (certbot runs inline). Use
   a generous client timeout; do not retry immediately on timeout — first
   re-list certificates to see whether it actually succeeded.
3. Attaching to a host: set `certificate_id` **and** the SSL/HSTS flags in
   the same host update; NPM cleans SSL flags when no certificate is
   attached.
4. Watch `expires_on` when listing; LE certs renew automatically ~30 days
   before expiry, but a failed renewal shows up as a stale/short
   `expires_on` plus `meta.letsencrypt_certificate`.
5. Deleting a certificate does not clean up hosts referencing it — they keep
   a dangling `certificate_id` until you re-point them.

## Common error modes

- `{"error": {"code": 400, "message": "Domains are invalid"}}` — missing or
  malformed `domain_names` for a letsencrypt request.
- Challenge failures — DNS-01 without valid provider credentials, or
  HTTP-01 when the domain is unreachable; check the NPM log source for
  letsencrypt entries.
- `key_type` only accepts `rsa` or `ecdsa`.
- Custom certificates: PEM material must be complete (BEGIN/END blocks);
  mismatched cert/key pairs are rejected at upload/validate.