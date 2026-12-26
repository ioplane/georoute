---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# IP intelligence TLS 1.3 client

This document specifies the `--source=ipintel` protocol contract, file permissions, cursor bounds, and set-subtraction verification implemented by `internal/ipintel` and `ipintel_source.go`.

## CLI and environment flags

| Flag | Environment variable | Required | Purpose |
|---|---|---|---|
| `--source` | `GEOROUTE_SOURCE` | No | Set to `ipintel` (defaults to `ripe`). |
| `--ipintel-url` | `GEOROUTE_IPINTEL_URL` | When `ipintel` | HTTPS origin URL (no path, query, fragment, or userinfo). |
| `--ipintel-token-file` | `GEOROUTE_IPINTEL_TOKEN_FILE` | When `ipintel` | Regular mode-`0600` bearer token file (<= 8192 bytes). |
| `--ipintel-ca-file` | `GEOROUTE_IPINTEL_CA_FILE` | No | Regular PEM CA bundle (<= 1 MiB) replacing system trust roots. |
| `--ipintel-blocklists` | `GEOROUTE_IPINTEL_BLOCKLISTS` | No | Comma-separated blocklist names subtracted from country prefixes. |

Passing any `--ipintel-*` flag while `--source=ripe` fails closed at startup.

## Refresh cycle and credential lifecycle

Each cycle executes six deterministic steps:

1. **Reload credentials and CA roots:** opens `--ipintel-token-file` and optional `--ipintel-ca-file` with `O_NOFOLLOW | O_NONBLOCK`, picking up rotated secrets on daemon ticks without restart. `defer tok.Zero()` wipes the shared token slice when the cycle returns.
2. **Fetch country snapshot:** queries `GET /v1/prefixes?country=<CC>&limit=1000` over TLS 1.3 (`MinVersion: tls.VersionTLS13`, redirects disabled). Empty snapshots, `/0` default routes, unmasked host bits, and IPv4-mapped IPv6 prefixes fail closed.
3. **Fetch named blocklists:** queries `GET /v1/blocklists?list=<name>&limit=1000` for each configured blocklist. Empty blocklists fail closed so an upstream glitch never removes blocklist protection.
4. **Merge extras and `bgp.tools` candidates:** merges `--extras-v4-file`, `--extras-v6-file`, and optional `bgp.tools` ASN prefixes, rejecting `/0` entries.
5. **Verified set subtraction:** computes `Aggregate(source) \ Aggregate(blocklists)` separately for IPv4 and IPv6, verifies `VerifyMinimalCover`, and checks exact membership at every interval boundary `{first(p), last(p), first(p)-1, last(p)+1}` via binary search.
6. **Target dispatch:** aborts if the resulting cover is empty, then applies to `frr`, `gobgp-feed`, `iosxe`, or `file`.

## Wire contract and resource bounds

Prefix page items carry `prefix`, `country`, `source` (`operator_override`, `ip2location_proxy`, `rfc8805_geofeed`, `bgp_rpki_irr`, `rir_delegated`, `ripestat`, `ipinfo`, `iplocate`, `dbip_lite`, or `ip2location_lite`), and `policy` (`201`, `202`, `203`, `block`, or `ignore`). Optional `GET /v1/asns` metadata enriches provider classification when `ipintel` runs inside `--source=multi`. Blocklist items are canonical CIDR strings. Every response page must contain a non-null `items` array and either a non-empty string `nextCursor` or explicit `nextCursor: null`.

| Limit | Default | Sentinel error |
|---|---:|---|
| `Limit` | `1000` items/page | HTTP error from server |
| `MaxPages` | `1000` pages/snapshot | `ipintel.ErrMaxPagesExceeded` |
| `MaxBodyBytes` | `4194304` bytes (4 MiB)/page | `ipintel.ErrBodyTooLarge` |
| Cursor uniqueness | 1 visit per cursor | `ipintel.ErrCursorCycle` |

RFC 9457 `application/problem+json` error responses parse into `*ipintel.ProblemError` with any echoed bearer token replaced by `[REDACTED]`. `ProblemError.Error()` prints only the numeric HTTP status and standard status phrase so server-controlled text never leaks into logs.
