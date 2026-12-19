# IP intelligence client

`internal/ipintel` reads snapshots. The daemon still uses its existing feed.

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
