---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# IP intelligence TLS 1.3 client

This reference is for operators and contributors who connect `georoute` to an IP intelligence API. It lists the flags, wire contract, limits and errors of `internal/ipintel` and its use in `internal/app`. Use it to configure the client and find the cause of a rejected snapshot.

## CLI and environment flags

| Flag | Environment variable | Required | Purpose |
|---|---|---|---|
| `--source` | `GEOROUTE_SOURCE` | No | Set to `ipintel` (defaults to `ripe`). |
| `--ipintel-url` | `GEOROUTE_IPINTEL_URL` | When `ipintel` | HTTPS origin URL (no path, query, fragment or userinfo). |
| `--ipintel-token-file` | `GEOROUTE_IPINTEL_TOKEN_FILE` | When `ipintel` | Regular mode-`0600` bearer token file (<= 8192 bytes). |
| `--ipintel-ca-file` | `GEOROUTE_IPINTEL_CA_FILE` | No | Regular PEM CA bundle (<= 1 MiB) that replaces the system trust roots. |
| `--ipintel-blocklists` | `GEOROUTE_IPINTEL_BLOCKLISTS` | No | Comma-separated blocklist names subtracted from country prefixes. |

If you pass any `--ipintel-*` flag with `--source=ripe`, startup fails with a configuration error.

## Refresh cycle and credential lifecycle

The diagram shows one single-source cycle with cursor pagination and token cleanup.

```mermaid
sequenceDiagram
    participant G as georoute
    participant K as Token file (0600)
    participant A as IP intelligence API
    participant T as Target

    G->>K: Reload token and CA with O_NOFOLLOW
    G->>A: Open TLS 1.3 connection (redirects disabled)
    loop Until nextCursor is null
        G->>A: GET /v1/prefixes with country, limit=1000 and cursor
        A-->>G: items and nextCursor
        G->>G: Check body size, item size, page count and cursor
    end
    loop For each named blocklist and page
        G->>A: GET /v1/blocklists with list, limit=1000 and cursor
        A-->>G: items and nextCursor
    end
    G->>G: Zero the token in memory
    G->>G: Merge extras and subtract blocklist intervals
    G->>G: Verify minimal cover and interval boundaries
    alt Cover is empty or a check fails
        G->>G: Stop the cycle
    else All checks pass
        G->>T: Dispatch the cover
    end
```

Each cycle runs six deterministic steps:

1. **Reload credentials and CA roots:**
   - GeoRoute opens `--ipintel-token-file` and the optional `--ipintel-ca-file` with `O_NOFOLLOW` and `O_NONBLOCK`.
   - Daemon ticks pick up rotated secrets without a restart.
   - `defer tok.Zero()` clears the shared token buffer when the fetch returns.
2. **Fetch the country snapshot:**
   - The client queries `GET /v1/prefixes?country=<CC>&limit=1000` over TLS 1.3 (`MinVersion: tls.VersionTLS13`, redirects disabled).
   - Empty snapshots, `/0` default routes, unmasked host bits and IPv4-mapped IPv6 prefixes fail closed.
3. **Fetch named blocklists:**
   - The client queries `GET /v1/blocklists?list=<name>&limit=1000` for each configured blocklist.
   - An empty blocklist fails closed. An upstream fault therefore never removes blocklist protection.
4. **Merge extras and `bgp.tools` candidates:** GeoRoute merges `--extras-v4-file`, `--extras-v6-file` and optional `bgp.tools` ASN prefixes. It rejects `/0` entries.
5. **Subtract and verify sets:**
   - GeoRoute computes `Aggregate(source) \ Aggregate(blocklists)` separately for IPv4 and IPv6.
   - It runs `VerifyMinimalCover`.
   - A binary search checks exact membership at every interval boundary `{first(p), last(p), first(p)-1, last(p)+1}`.
6. **Dispatch to the target:** GeoRoute stops if the resulting cover is empty. Otherwise it applies the cover to `frr`, `gobgp-feed`, `iosxe` or `file`.

## Wire contract

Each `/v1/prefixes` item must contain a canonical `prefix`, the requested `country`, and a valid pair of `source` and `policy`. One invalid item rejects the entire snapshot in both single-source and multi-source mode.

This page contains one routable item and ends the pagination:

```json
{
  "items": [
    {
      "prefix": "192.0.2.0/24",
      "country": "UZ",
      "source": "rir_delegated",
      "policy": "201",
      "asn": 64496
    }
  ],
  "nextCursor": null
}
```

| Remote `source` | Allowed `policy` |
|---|---|
| `ip2location_proxy` | `block`, `ignore` |
| `rfc8805_geofeed`, `bgp_rpki_irr`, `rir_delegated`, `ripestat`, `ipinfo`, `iplocate`, `dbip_lite`, `ip2location_lite` | `201`, `202`, `203`, `block`, `ignore` |

- Only local `--extras-v4-file` and `--extras-v6-file` entries can claim `operator_override`.
- In multi-source mode, static exclusions (rank `0`) take precedence over local overrides (rank `10`). VPN and proxy blocks (rank `15`) follow.
- GeoRoute skips remote `ignore` rows before the merge, even for `rfc8805_geofeed`.
- If no rows remain, GeoRoute rejects the snapshot, even when local extras exist.
- In multi-source mode, a snapshot with only `block` rows can still exclude routes from other sources.
- In a [direct RFC 8805 geofeed](data-sources.md), a blank country still suppresses lower-ranked claims.

## Origin ASN and provider policy

A prefix may include a numeric `asn` from `1` through `4294967294`. GeoRoute rejects explicit `null`, strings and out-of-range values. For example, `"asn":64496` links a prefix to `{"asn":64496,"org":"Example Hosting"}` in `GET /v1/asns`.

### Provider flags: multi-source mode only

`--exclude-provider-types`, `--policy-by-provider` and `--asn-catalog` work only in multi-source mode, for example with `--sources=rir,ipintel`.

- With `--source=ipintel`, each of these flags stops the startup with exit code `2`. The rule also covers their `GEOROUTE_*` variables.
- An explicit `--policy-by-provider=false` has the same effect.
- The error text contains `--<flag> requires multi-source mode`, for example:

```text
invalid startup flag configuration: --policy-by-provider requires multi-source mode
```

If `--exclude-provider-types` or `--policy-by-provider` is active in multi-source mode, these rules apply:

- The ASN catalog must not be empty.
- Every row except `ignore` must have an ASN and a matching organization that the classifier recognizes. The default `enterprise` classification does not confirm a match.
- GeoRoute aborts the cycle if two known provider types disagree for any ASN. This includes conflicting rows in one catalog and entries in `/v1/asns` without a corresponding prefix.

GeoRoute rejects duplicate ASNs in the IPIntel catalog. IPinfo retains known provider types even when the country is missing.

In [multi-source mode](data-sources.md), the order is fixed:

1. GeoRoute reads independent catalogs and geolocation data.
2. With `ipinfo` and `--ipinfo-batch-asns`, it queries IPinfo for all ASNs from that phase and any explicit `--ipinfo-asns`.
3. It runs `bgptools` and `mrt`.
4. It checks `ipintel` against the full local catalog.

Policy replacement in multi-source mode:

- Provider exclusions and explicit `block` rows retain their blocking policy during classification.
- Before `--gobgp-policy-filter` runs, `--policy-by-provider` replaces every remote routing policy, including `202` and `203`. The new value is the [provider policy](data-sources.md).
- Without either provider flag, the cycle can continue with a warning if the catalog request fails.

### Policy filter in single-source mode

With `--source=ipintel`, GeoRoute does not request the ASN catalog and does not classify providers. `--gobgp-policy-filter` selects rows by the `policy` value that the API returned:

- The filter accepts `201`, `202`, `203` or a comma-separated list of them. Without the filter, GeoRoute keeps all three policies.
- GeoRoute always subtracts `block` rows and named blocklists. The filter does not affect them.
- The filter does not apply to operator extras.
- If the filter leaves no routable row, the cycle fails, even when operator extras exist.

## Page limits and errors

Blocklist items are canonical CIDR strings. Every response page must contain a non-null `items` array. It must also contain a non-empty string `nextCursor` or an explicit `nextCursor: null`.

The client rejects a page if any JSON value in `items` exceeds 64 KiB (65,536 bytes). The limit includes quotes and braces. It excludes commas and whitespace between items.

| Limit | Default | Sentinel error |
|---|---:|---|
| `Limit` | `1000` items/page | HTTP error from server |
| `MaxPages` | `1000` pages/snapshot | `ipintel.ErrMaxPagesExceeded` |
| `MaxBodyBytes` | `4194304` bytes (4 MiB)/page | `ipintel.ErrBodyTooLarge` |
| Cursor uniqueness | 1 visit per cursor | `ipintel.ErrCursorCycle` |

RFC 9457 `application/problem+json` error responses parse into `*ipintel.ProblemError`. The client replaces any echoed bearer token with `[REDACTED]`. `ProblemError.Error()` prints only the numeric HTTP status and the standard status phrase. Server-controlled text therefore never leaks into logs.

## Examples

> **Warning:** Do not overwrite an active token file. An empty or wrong token breaks authentication to the IP intelligence API.

Create the first token file. `set -C` stops the command if the file exists:

```bash
sudo sh -c 'umask 077; set -C; : > /etc/georoute/ipintel.token'
```

**Stop condition:** Open and edit the file only if the command exited with status `0`. If the command fails because the file exists, stop immediately. Do not edit the file. Follow the token rotation procedure below instead.

After exit status `0`, write the bearer token into the file with an editor.

To rotate the token, write the new value to a separate file and switch atomically:

1. Create the new file. Then write the new token into it with an editor:

   ```bash
   sudo sh -c 'umask 077; set -C; : > /etc/georoute/ipintel.token.new'
   ```

2. Check that the file has content and mode `600`:

   ```bash
   sudo stat -c '%a %s %F' /etc/georoute/ipintel.token.new
   ```

3. Switch to the new token:

   ```bash
   sudo mv /etc/georoute/ipintel.token.new /etc/georoute/ipintel.token
   ```

The next cycle reads the new token. Revoke the previous token after a successful cycle.

Check the snapshot without changing the node. Replace the example origin and blocklist name:

```bash
sudo georoute \
  --country=UZ \
  --source=ipintel \
  --ipintel-url=https://ipintel.example.com \
  --ipintel-token-file=/etc/georoute/ipintel.token \
  --ipintel-ca-file=/etc/georoute/ipintel-ca.pem \
  --ipintel-blocklists=vpn \
  --dry-run
```

Expected result: exit code `0` and these messages in the log. The example omits the `time` and `run_id` fields.

```text
level=INFO msg="fetching IP intelligence snapshot" country=uz
level=INFO msg="raw fetched" country=uz v4_count=<N> v6_count=<N> blocks_v4_count=<N> blocks_v6_count=<N> source=ipintel duration=<DURATION>
```

## Related documents

- [Configuration and CLI reference](configuration.md)
- [Multi-source provenance and external providers](data-sources.md)
- [Security threat model](security/threat-model.md)
