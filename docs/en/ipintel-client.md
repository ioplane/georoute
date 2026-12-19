# IP intelligence client

`internal/ipintel` reads bounded IP intelligence snapshots. Select it in the
daemon with `--source=ipintel`. The default remains `--source=ripe`.

## Daemon integration

| Flag | Required | Purpose |
|---|---|---|
| `--source` | no | `ripe` (default) or `ipintel` |
| `--ipintel-url` | when `ipintel` | HTTPS base URL |
| `--ipintel-token-file` | when `ipintel` | Regular mode-`0600` bearer token file |
| `--ipintel-ca-file` | no | PEM CA bundle replacing system trust roots |
| `--ipintel-blocklists` | no | Comma-separated blocklist names to subtract |

Startup validation enforces:

- `--country` must match ASCII `^[A-Za-z]{2}$` before uppercasing in both
  `ripe` and `ipintel` modes.
- Any `--ipintel-*` flag is rejected when `--source=ripe`.
- `--ipintel-blocklists` rejects empty entries, duplicates, and names outside
  `^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$`.
- `--ipintel-ca-file` must be a non-symlink regular file up to 1 MiB containing
  at least one valid X.509 `CERTIFICATE` PEM block and no trailing non-whitespace
  data. It replaces system root CAs.

Each refresh cycle performs these steps:

1. Loads the token file inside the cycle call so daemon ticks pick up rotated
1. Loads `--ipintel-token-file` and optional `--ipintel-ca-file` on every
   fetch cycle (not only at startup), picking up rotated tokens and CAs
   without restart. Both files must be regular, non-symlink files (opened
   with `O_NOFOLLOW | O_NONBLOCK`). `defer tok.Zero()` erases the shared
   buffer on return; Go HTTP `Authorization` header strings can remain in
   memory until GC. Empty `--source=""` defaults to `ripe`.
2. Fetches country prefixes with `FetchPrefixes` and closes idle connections
   on return (`defer client.Close()`). Empty country snapshots and `/0` or
   IPv4-mapped IPv6 prefixes fail closed.
3. Fetches each named blocklist with `FetchBlocklists`. Empty blocklists and
   IPv4-mapped IPv6 prefixes fail closed.
4. Merges optional `--extras-v4-file`, `--extras-v6-file`, and `bgp.tools`
   candidates, rejecting any `/0` prefix in `ipintel` mode.
5. Subtracts blocklists separately per address family (IPv4 and IPv6), checks
   `VerifyMinimalCover` when non-empty, and verifies exact set difference at
   all interval boundary points via binary search.
6. Fails closed if the combined IPv4+IPv6 cover is empty, then passes the
   cover to the existing `nft -> FRR` or `--target=gobgp-feed` pipeline.

## Server compatibility

The client sends `GET /v1/prefixes?country=UZ&limit=1000` or
`GET /v1/blocklists?list=example&limit=1000`. It adds the opaque
`cursor` on subsequent requests.

**Deployment blocker.** The server in
[infra-ansible](https://github.com/infra4/iac/infra-ansible/-/blob/c7ad7f1d6919c327cf22acb45419216fdc5ffd35/roles/edge_ip_intel/files/edge_ip_intel_api.py)
accepts only `prefix` and `cursor` on both routes. Confirm support for the
requested filters and page size before deployment. The client never retries
without filters.

The [OpenAPI schema](https://github.com/infra4/iac/infra-ansible/-/blob/c7ad7f1d6919c327cf22acb45419216fdc5ffd35/roles/edge_ip_intel/files/openapi.json)
defines prefix objects with `prefix`, `country`, `source` and `policy`.
Blocklist items are CIDR strings. Every page requires an array of items and
a nonempty continuation string or explicit `nextCursor: null`.
The client rejects country mismatches, malformed CIDRs, host bits and
noncanonical spelling. It returns a sorted minimal disjoint cover across
all pages. Apply the feed's exclusion rules and call `VerifyMinimalCover`
before publication. An empty snapshot cannot pass that check.

## Configuration

Set `Config.BaseURL` to an HTTPS origin and pass the result of
`LoadTokenFile` as `Config.Token`. Use a regular file with mode `0600`
in a trusted directory. The loader rejects a final symlink and accepts one
optional trailing LF. Alternatively, call `TokenFromBytes` and clear the
original slice. Tokens hold up to 8192 bytes. Never put them in command
arguments, URLs or logs. Call `Zero` after the last request finishes.
It clears shared token storage. HTTP header strings can remain in memory.

`NewClient` requires TLS 1.3 and verifies the server with system roots or
`Config.RootCAs`. It refuses redirects. For isolated tests only,
`AllowInsecureLoopback` permits HTTP on 127.0.0.1, [::1] and localhost
(pinned to 127.0.0.1). Use a test credential there.

`Healthz` and `Readyz` send unauthenticated GET requests to `/healthz`
and `/readyz`. Each request has a 30-second timeout, including up to
5 seconds for the TLS handshake and 10 seconds for response headers.
Set a context deadline for the entire fetch.

## Failures

Zero values select these defaults.

| Setting | Default | Failure |
|---|---:|---|
| Limit | 1000 requested items | Server may reject the query |
| MaxPages | 1000 pages | ErrMaxPagesExceeded |
| MaxBodyBytes | 4194304 per response | ErrBodyTooLarge |

A repeated cursor returns `ErrCursorCycle`. Any failure discards partial
results. Use `errors.Is` for limits and context cancellation. Use
`errors.As` with `*ProblemError` for RFC 9457 responses. Treat its fields
as untrusted data. Log only the error string. Other HTTP failures expose
the status and at most 64 bytes of a standard reason phrase.
