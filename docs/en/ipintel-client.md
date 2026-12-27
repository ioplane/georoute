---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# IP intelligence TLS 1.3 client

This guide covers the IP intelligence client in `internal/ipintel` and its use in `internal/app`.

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

Each `/v1/prefixes` item must contain a canonical `prefix`, the requested `country`, and a valid pair of `source` and `policy`.
One invalid item rejects the entire snapshot in both single-source and multi-source mode.

| Remote `source` | Allowed `policy` |
|---|---|
| `ip2location_proxy` | `block`, `ignore` |
| `rfc8805_geofeed`, `bgp_rpki_irr`, `rir_delegated`, `ripestat`, `ipinfo`, `iplocate`, `dbip_lite`, `ip2location_lite` | `201`, `202`, `203`, `block`, `ignore` |

Only local `--extras-v4-file` and `--extras-v6-file` entries can claim `operator_override`.
In multi-source mode, static exclusions (rank `0`) take precedence over local overrides (rank `10`), then VPN and proxy blocks (rank `15`).
GeoRoute skips remote `ignore` rows before merging, even for `rfc8805_geofeed`.
If no rows remain, GeoRoute rejects the snapshot even when local extras exist.
In multi-source mode, a snapshot containing only `block` rows can still exclude routes from other sources.
In a [direct RFC 8805 geofeed](data-sources.md), a blank country still suppresses lower-ranked claims.

### Origin ASN and provider policy

A prefix may include a numeric `asn` from `1` through `4294967294`.
GeoRoute rejects explicit `null`, strings and out-of-range values.
For example, `"asn":64496` links a prefix to `{"asn":64496,"org":"Example Hosting"}` in `GET /v1/asns`.

If either `--exclude-provider-types` or `--policy-by-provider` is active, both modes require a nonempty ASN catalog.
Every row except `ignore` must have an ASN and a matching organization that the classifier recognizes.
The default `enterprise` classification does not confirm a match.
GeoRoute rejects duplicate ASNs in the IPIntel catalog.
With either provider flag, GeoRoute aborts the cycle if two known provider types disagree for any ASN.
This includes conflicting rows in one catalog and entries in `/v1/asns` without a corresponding prefix.
IPinfo retains known provider types even when the country is missing.

In [multi-source mode](data-sources.md), GeoRoute reads independent catalogs and geolocation data first.
With `ipinfo` and `--ipinfo-batch-asns`, it queries IPinfo for all ASNs from that phase and any explicit `--ipinfo-asns`.
It then runs `bgptools` and `mrt` before checking `ipintel` against the full local catalog.

Provider exclusions and explicit `block` rows retain their blocking policy during classification.
Before `--gobgp-policy-filter` runs, `--policy-by-provider` replaces every remote routing policy, including `202` and `203`, with the [provider policy](data-sources.md).
Without either provider flag, single-source mode skips the catalog request. Multi-source mode can continue with a warning if the request fails.

### Page limits

Blocklist items are canonical CIDR strings. Every response page must contain a non-null `items` array and either a non-empty string `nextCursor` or explicit `nextCursor: null`.

The client rejects a page if any JSON value in `items` exceeds 64 KiB (65,536 bytes).
The limit includes quotes and braces. It excludes commas and whitespace between items.

| Limit | Default | Sentinel error |
|---|---:|---|
| `Limit` | `1000` items/page | HTTP error from server |
| `MaxPages` | `1000` pages/snapshot | `ipintel.ErrMaxPagesExceeded` |
| `MaxBodyBytes` | `4194304` bytes (4 MiB)/page | `ipintel.ErrBodyTooLarge` |
| Cursor uniqueness | 1 visit per cursor | `ipintel.ErrCursorCycle` |

RFC 9457 `application/problem+json` error responses parse into `*ipintel.ProblemError` with any echoed bearer token replaced by `[REDACTED]`. `ProblemError.Error()` prints only the numeric HTTP status and standard status phrase so server-controlled text never leaks into logs.
