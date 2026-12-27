---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Multi-source provenance and external providers

This reference is for operators who combine several prefix sources with `--source=multi` or `--sources=...`. It lists source ranks, provider policies, cache rules, credentials and license notices. Use it to select sources and predict which claim wins at each address.

## Sweep-line authority model

A single feed can contain stale allocations, cross-border sub-assignments of a local Internet registry (LIR), and unclassified VPN or hosting ASNs. In multi-source mode, `internal/provenance` converts every IPv4 and IPv6 observation into an exact 128-bit integer interval `[start, end]`. It uses no floating-point arithmetic. A single min-heap sweep resolves the overlaps:

1. **Authority rank (`Source.Rank()`):** the smaller numeric rank wins at every address point.
2. **Longest-prefix specificity (`SourceBits`):** if two observations share a rank, the more specific original prefix wins.
3. **Fail-closed hard blocks (`PolicyBlock`):** proxy feeds, anonymous or VPN flags, and `--exclude-provider-types` matches get rank `15`. They carve out RIR or BGP country blocks. Explicit operator extras (rank `10`) can still override them.
4. **Boundary-point oracle:** in both default-free zone (DFZ) modes, `verifySweepOracle` splits the address space at every input, eligible DFZ and output boundary.

The oracle works independently of the sweep:

- A tournament tree selects the winning input for each span.
- When DFZ confirmation is required, a valid DFZ announcement must also cover the span.
- The oracle checks the combined cover and the policies `201`, `202`, `203` and `block`.
- A winning `block` excludes the span from every output.

The SVG shows how these sources pass through pinning, two passes, the merge and the oracle.

![Two-pass streaming merge pipeline of georoute](../assets/streaming-merge-pipeline.svg)

The Mermaid diagram shows the provenance groups and the policy split.

```mermaid
flowchart LR
    RIR["5 RIR delegated files and RIPE Stat"] --> Sweep["128-bit min-heap sweep-line"]
    Geo["IPinfo, IPLocate, DB-IP, IP2Location"] --> Sweep
    Overrides["RFC 8805 geofeed, operator extras, blocklists"] --> Sweep
    BGP["MRT RIB (BGPKIT), bgp.tools, RPKI VRPs"] --> Sweep
    Sweep --> Policies["Policies: 201 (ISP), 202 (cloud), 203 (CDN), block (VPN)"]
    Policies --> Targets["One target: FRR and nftables, signed GoBGP feed, Cisco IOS XE or CIDR file"]
```

## Authority ranking table

| Rank | Provenance ID | CLI provider or flag | Auth required | Role in resolution |
|---:|---|---|---|---|
| `0` | Static exclusion | `--blocklist-sources`, `--exclude-special-use`, RPKI `AS0` | No | Unconditional subtraction (RFC 6890 bogons, operator blocklists, RFC 7607 AS0). |
| `10` | `operator_override` | `--extras-v4-file`, `--extras-v6-file` | No | Highest routable authority. Overrides proxy blocks and foreign geofeeds. |
| `15` | `ip2location_proxy` | `--ip2proxy-db`, `--exclude-provider-types`, anonymous and VPN flags | Token (Lite) | Carves out VPN, Tor, open proxies and excluded provider classes. |
| `20` | `rfc8805_geofeed` | `geofeed` (`--geofeed-sources`) | No | Operator-published RFC 8805 CSV relocations of sub-allocations and blank-country suppressions. |
| `30` | `bgp_rpki_irr` | `mrt`, `bgptools`, `--rpki-vrp-source` | No | Live DFZ BGP RIB announcements validated against RFC 6811 RPKI VRPs. |
| `40` | `rir_delegated` | `rir` (`ripencc,arin,apnic,lacnic,afrinic`) | No | Authoritative RIR `allocated`/`assigned` IPv4, IPv6 and national ASN registries. |
| `45` | `ripestat` | `ripe` | No | RIPE Stat `country-resource-list` HTTPS API snapshot. |
| `50` | `ipinfo` | `ipinfo` (`--ipinfo-token-file`) | Token | IPinfo Lite/Core/Plus CSV or JSONL downloads and the `/AS{asn}` + `/batch` REST API. |
| `60` | `iplocate` | `iplocate` (`--iplocate-token-file` optional) | Optional key | IPLocate commercial daily download, or open CC BY 4.0 daily `ip-to-country` + `ip-to-asn`. |
| `70` | `dbip_lite` | `dbip` | No | DB-IP Lite monthly Country/City + ASN `.csv.gz` with automatic previous-month `HEAD` fallback. |
| `80` | `ip2location_lite` | `ip2location` (`--ip2location-token-file`) | Token | IP2Location `DB1LITEIPV6` database of 128-bit decimal integer ranges. |

For `ipintel`, GeoRoute validates [remote sources, policies and origin ASNs](ipintel-client.md) before the merge. Remote `ignore` rows never enter the sweep.

For RIR IPv4 records, GeoRoute requires a positive address count that fits in the remaining IPv4 space. It checks the count before it calculates the last address. GeoRoute rejects the feed if the CIDR cover is empty or contains a default route.

## Provider classification and routing policies

`georoute` classifies autonomous systems from AS names, domains and IPinfo privacy or type attributes. It also reads the optional `--asn-catalog` file (JSON or CSV).

| Provider class | Derived policy | Typical BGP / PBR treatment |
|---|---|---|
| `isp`, `mobile`, `enterprise`, `education`, `unknown` | `201` | Primary residential, mobile and national eyeball exit routes. |
| `hosting`, `cloud` | `202` | Datacenter and cloud workloads (optional separate community or filter). |
| `cdn` | `203` | Anycast and content delivery networks. |
| `vpn` (including proxy, Tor, relay, anonymous) | `block` | Excluded fail-closed when `--policy-by-provider` or `--exclude-provider-types=vpn` is active. |

Use `--gobgp-policy-filter=201` or `--gobgp-policy-filter=201,203` to emit only selected routing policies into the target adapter.

## Provider file cache

### Request key

- GeoRoute checks the URL before any cache lookup. It rejects URLs with user credentials.
- The key includes the adapter, database, canonical origin and path. It also includes data selectors such as `file` and `variant`, and the authentication mode.
- GeoRoute hashes the bearer token, `Authorization` header and authentication query parameters with SHA-256. The key includes this fingerprint.
- Open and authenticated IPLocate feeds have separate keys.
- Token rotation changes the key. Source order does not change it.
- Custom query selectors also distinguish feeds that share a path.

### Validation

- GeoRoute parses the entire download before publication. It checks archive integrity, record validity and nonempty results.
- IP2Location and IP2Proxy reject mixed IPv4 and IPv6 decimal streams, even for rows without a country. An IPv6 database may contain mapped IPv4 ranges.
- If validation fails, the refresh fails and the previous reference stays intact.
- On a cache hit, GeoRoute computes SHA-256 over the blocks it passes to the parser. It verifies a block again if a ZIP reader seeks back to it.
- The `bgp.tools` cache uses the same `.blob` and `.ref` format.
- During DFZ ingestion, GeoRoute skips IPv4 and IPv6 default routes and keeps valid non-default routes.

### Refresh intervals

These defaults apply when `--cache-refresh-ttl` is zero.

| Files | Interval |
|---|---|
| RPKI VRPs (fixed) | `15m` |
| MRT, `bgp.tools` `table.jsonl` | `2h` |
| Geofeeds | `6h` |
| RIR, IPinfo, IPLocate, ASN catalog, blocklists, `bgp.tools` `asns.csv` | `24h` |
| DB-IP, IP2Location, IP2Proxy | `168h` |

### Refresh and conditional requests

RIPE, provider downloads and `bgp.tools` require TLS 1.3. Use `--allow-tls12-sources` (`GEOROUTE_ALLOW_TLS12_SOURCES=true`) only for mirrors that require TLS 1.2.

- RIPE contacts the source on every run. Providers refresh after the interval above.
- Each atomic `.ref` binds the request key, blob SHA-256, timestamp, `ETag` and `Last-Modified`.
- RIPE keeps validators in the same CRC-checked gzip as the feed. GeoRoute rejects RIPE cache files with a second gzip stream or any trailing bytes.
- If an `ETag` echoes a credential or query parameter value, GeoRoute discards both `ETag` and `Last-Modified`.
- During this check, GeoRoute also discards both headers if a `%XX` escape or a `+` remains after URL decoding.
- GeoRoute refreshes entries without validators unconditionally.
- GeoRoute sends `If-None-Match`, `If-Modified-Since` or both for verified entries.
- GeoRoute removes both headers on each redirect. A redirected request must return a full response.
- If the final URL differs from the original URL, GeoRoute caches the body without the mirror's validators.

GeoRoute accepts HTTP `304` only if the final request carried the stored validators:

1. The response must repeat the stored `ETag` exactly, including any `W/` prefix.
2. If the cache stores only `Last-Modified`, the response must repeat that date exactly.
3. GeoRoute then checks the generation again and parses the file.

A changed reference, missing file, digest mismatch or parser error stops the refresh without a second request. A valid `304` renews metadata under lock and preserves the provider blob. The `--dry-run` mode never writes.

For monthly DB-IP archives, `--dry-run` checks the cache without sending `HEAD` or `GET`. If the current month's entry is missing or expired, GeoRoute checks the previous month's entry. The previous archive must be fresh and pass validation. A corrupt current entry stops the lookup.

### Retry and stale fallback

- HTTP `408`, `429`, `5xx` and transient network failures allow retries.
- GeoRoute honors `Retry-After` in seconds or HTTP date format. It adds 1–256 ms of jitter within `--run-timeout`.
- When retries stop, a verified snapshot no older than `--cache-max-stale-age` may serve the request. Zero disables fallback.
- Each use logs a warning and increments `georoute_provider_cache_stale_total{provider}`.
- Cancellation, TLS failures, permanent client errors and invalid HTTP `200` data prohibit fallback.

## Provider credentials

GeoRoute loads all credentials from regular mode-`0600` files opened with `O_NOFOLLOW`. It applies these rules to every token:

- The command line never accepts a token.
- Cache filenames never contain a token.
- Cross-origin redirects drop the token.
- Transport errors show a redacted value.
- Each cycle ends with `tok.Zero()`, which clears the token in memory.

### IPinfo database download and REST API

`internal/providers` supports two IPinfo interfaces:

- **Bulk downloads:** `ipinfo_lite.csv.gz`, `ipinfo_lite.json.gz`, `ipinfo_asn.csv.gz`, `ipinfo_asn.json.gz`, Core and Plus.
- **REST endpoints of the official IPinfo Go SDK:** `GET /AS{asn}/json` and `POST /batch?filter=1` with up to 1,000 ASNs per request. They use `Authorization: Bearer` authentication and `rpki_status` filtering.

> **Warning:** Do not overwrite an active token file. An empty or wrong token breaks authentication to IPinfo.

Create the first token file. `set -C` stops the command if the file exists:

```bash
sudo sh -c 'umask 077; set -C; : > /etc/georoute/ipinfo.token'
```

Then write the IPinfo token into it with an editor. To rotate the token, follow the [token rotation steps](ipintel-client.md#examples) with this file name.

A dry run requires fresh cache entries for RIR, IPinfo, IPLocate and DB-IP:

```bash
georoute \
  --country=UZ \
  --source=multi \
  --sources=rir,ipinfo,iplocate,dbip \
  --ipinfo-token-file=/etc/georoute/ipinfo.token \
  --iplocate-token-file=/etc/georoute/iplocate.token \
  --exclude-provider-types=vpn \
  --policy-by-provider \
  --exclude-special-use \
  --dry-run
```

Query selected ASNs through the REST batch API without a bulk file download:

```bash
georoute \
  --country=UZ \
  --sources=ipinfo \
  --ipinfo-token-file=/etc/georoute/ipinfo.token \
  --ipinfo-asns=AS64496,AS64497 \
  --dry-run
```

Response rules:

- The single-ASN response must contain the exact requested `asn`, such as `AS64496`.
- Each batch must contain exactly the requested keys. If an entry omits `asn`, its key identifies the ASN.
- An explicit `asn` must match the key exactly.
- GeoRoute validates the entire batch before it updates the snapshot.

IPinfo CSV flags accept an empty field, `false` or `0` as false and `true` or `1` as true. GeoRoute ignores surrounding whitespace and letter case. It checks all 8 flags and rejects the feed if any flag has another value.

### IPLocate

With `--iplocate-token-file` and an API key with download entitlement, GeoRoute queries these files:

- `https://www.iplocate.io/download/ip-to-country.csv.zip?variant=daily`
- `https://www.iplocate.io/download/ip-to-asn.csv.zip?variant=daily`

The default `--iplocate-allow-open-fallback=true` applies to lookup-only keys and unauthenticated runs. They automatically fall back to the open daily CC BY 4.0 databases of IPLocate.

### IP2Location and IP2Proxy

With `--ip2location-token-file`, GeoRoute downloads from `https://www.ip2location.com/download`:

- `DB1LITEIPV6` (`--ip2location-db=DB1LITEIPV6`)
- optional `PX2LITEIPV6` (`--ip2proxy-db=PX2LITEIPV6`)

GeoRoute converts exact 128-bit decimal ranges into a minimal CIDR cover and unmaps `::ffff:0:0/96` IPv4 rows.

## BGP RIBs and RPKI VRPs

With `--require-dfz-announced`, an address must belong to both the winning country policy and the eligible DFZ cover. MRT and `bgp.tools` retain each announced prefix and origin ASN together, including origins outside the target country.

- An empty RIB record or a path without a final `AS_SEQUENCE` cannot confirm an announcement.
- MRT skips paths that contain AS0 or a reserved last ASN (RFC 7300).
- A malformed MRT attribute or an invalid `bgp.tools` ASN stops ingestion.
- With `--rpki-vrp-source`, GeoRoute checks each pair against the VRPs before aggregation. It accepts `Valid` and `NotFound` and rejects `Invalid`.
- One eligible origin suffices. If all origins are invalid, the announcement cannot confirm a geographic observation, even when that observation has no ASN.

For `--dry-run`, use a local MRT dump and fresh RIR and IPinfo cache entries:

```bash
georoute \
  --country=UZ \
  --sources=rir,ipinfo,mrt \
  --ipinfo-token-file=/etc/georoute/ipinfo.token \
  --mrt-sources=/var/lib/georoute/rib.mrt.gz \
  --rpki-vrp-source=/var/lib/routinator/vrps.json \
  --require-dfz-announced \
  --exclude-special-use \
  --dry-run
```

For live discovery through BGPKIT Broker, replace `--mrt-sources` with `--bgpkit-collectors=route-views2,rrc00` and omit `--dry-run`.

To confirm announcements with `bgp.tools`, supply a contact `User-Agent` and a dedicated cache directory. Without `--bgptools-asns`, GeoRoute selects the national ASNs from the other sources:

```bash
georoute \
  --country=UZ \
  --sources=rir,bgptools \
  --bgptools-user-agent='example-operator noc@example.com' \
  --bgptools-cache-dir=/var/lib/georoute/bgptools \
  --require-dfz-announced \
  --target=file \
  --mode=render \
  --target-output=/var/lib/georoute/uz.txt
```

## Processing order

GeoRoute runs the selected sources in four phases, regardless of their order in `--sources`.

1. **Independent sources:**
   - Load extras and blocklists.
   - Read `dbip`, `geofeed`, the `ip2location` and `ipinfo` databases, `iplocate`, `ripe` and `rir`.
   - Validate `--asn-catalog` and select ASN metadata.
2. **IPinfo enrichment:** if `ipinfo` is selected, query the IPinfo ASN API for `--ipinfo-asns`. With `--ipinfo-batch-asns`, include all ASNs from phase 1, even those with a foreign or missing country. Query each ASN once.
3. **BGP sources:** run `bgptools` and `mrt` with the enriched catalog. Automatic selection includes an ASN if any recorded country matches `--country`.
4. **IP intelligence:** fetch `ipintel` last. With `--exclude-provider-types` or `--policy-by-provider`, check the entire `/v1/asns` catalog against local classifications. This check includes ASNs without a remote prefix.

After source selection, the [second pass](architecture.md) verifies snapshots, selects overlaps and streams VRPs into the sharded merge.

### Record limits and class conflicts

- DB-IP, IPinfo, IPLocate, IP2Location, IP2Proxy and the ASN catalog accept CSV records up to 64 KiB. The limit includes separators and line breaks inside quoted fields.
- The same limit applies to each ASN catalog JSON object and each IPinfo JSONL record, excluding its line ending.
- With either provider flag, GeoRoute checks every ASN for conflicts, including unselected foreign origins.
- GeoRoute applies the classification to every observation that overlaps the final target envelope.
- A conflict between known provider types stops the cycle. Local conflicts stop it before BGP selection, and remote conflicts before publication.

## Upstream data attributions

If you redistribute rendered feeds or artifacts derived from open databases, preserve the upstream notices for your enabled `--sources`:

- **RIR Extended Delegated, RIPE RIS and RIPE Stat:** courtesy of RIPE NCC, ARIN, APNIC, LACNIC and AFRINIC.
- **University of Oregon RouteViews:** MRT RIB archives licensed under CC BY 4.0 (`routeviews.org`), indexed via BGPKIT Broker.
- **IPinfo Lite:** IP address data powered by [IPinfo](https://ipinfo.io), licensed under CC BY-SA 4.0 (or commercial agreement for Core/Plus).
- **IPLocate Open Databases:** IP address data powered by [IPLocate.io](https://www.iplocate.io), licensed under CC BY 4.0.
- **DB-IP Lite:** IP geolocation by [DB-IP](https://db-ip.com), licensed under CC BY 4.0.
- **IP2Location / IP2Proxy LITE:** includes IP2Location LITE data available from `https://lite.ip2location.com` (CC BY-SA 4.0).

## Related documents

- [Configuration and CLI reference](configuration.md)
- [Multi-source streaming architecture](architecture.md)
- [IP intelligence TLS 1.3 client](ipintel-client.md)
