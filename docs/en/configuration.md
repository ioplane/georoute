---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Configuration and CLI reference

This reference is for operators who configure `georoute`. It documents every command-line flag, `GEOROUTE_*` environment variable, HTTP endpoint, Prometheus metric and exit code. Use it to select valid settings and to find the cause of a startup error.

## Precedence rules

1. Each explicit CLI flag (`--<flag>=<value>`) overrides its own environment variable.
2. Unvisited flags fall back to `GEOROUTE_<FLAG_NAME>` (hyphens replaced with underscores, uppercase). GeoRoute ignores empty values except for `GEOROUTE_CIRCUIT_BREAKER` and `GEOROUTE_CIRCUIT_BREAKER_*` and the settings in the IOS XE configuration generation table.
3. Unset country-dependent parameters derive automatically from `--country` (`<CC>` uppercase, `<cc>` lowercase).

`--mode` and `--target-mode` name the same setting. GeoRoute resolves each name against its own variable,
`GEOROUTE_MODE` or `GEOROUTE_TARGET_MODE`. If both names supply a value, the values must match.
For example, combining `--mode=render` with `GEOROUTE_TARGET_MODE=apply` causes GeoRoute to exit with code `2`.

The diagram shows the order in which GeoRoute resolves and checks the settings.

```mermaid
flowchart TD
    Flags["Explicit CLI flags"] --> Env["GEOROUTE_* variables for flags that are not set"]
    Env --> Early{"Are signed output, circuit breaker and HTTP settings valid?"}
    Early -->|"No"| Exit2["Exit code 2"]
    Early -->|"Yes"| Derived["Defaults derived from --country"]
    Derived --> Mode{"Do the source, target and mode match?"}
    Mode -->|"No"| Exit2
    Mode -->|"Yes"| Paths{"Are all artifact paths distinct?"}
    Paths -->|"No"| Exit2
    Paths -->|"Yes"| Lock["Take the country lock and start the cycle"]
```

### Example: a mode conflict

```bash
GEOROUTE_TARGET_MODE=apply georoute --mode=render --target=file
```

GeoRoute prints this error to stderr and exits with code `2`:

```text
invalid GEOROUTE_* environment variable: GEOROUTE_TARGET_MODE: invalid startup flag configuration: --mode and --target-mode must agree
```

### Example: an environment file

This file runs a daemon for one country. GeoRoute derives the lock, cache and set names from `GEOROUTE_COUNTRY`:

```ini
GEOROUTE_COUNTRY=UZ
GEOROUTE_REFRESH_INTERVAL=12h
GEOROUTE_HTTP_ADDR=127.0.0.1:9090
GEOROUTE_LOG_FORMAT=json
```

## Startup checks

In single-source mode (`--source=ripe` or `--source=ipintel`), omit the following multi-source options
and their `GEOROUTE_*` variables. Even an explicit `false` causes exit code `2`.

- `--blocklist-sources`, `--require-dfz-announced`, `--rpki-vrp-source`
- `--asn-catalog`, `--exclude-provider-types`, `--policy-by-provider`

For IP intelligence blocklists, use `--ipintel-blocklists`.
To apply multi-source filters, select providers with `--sources`.

Before creating the lock or writing files, GeoRoute checks that these paths are distinct, including defaults.

- `--frr-conf`, `--lock-file`, `--cache-file`, `--last-success-file`
- `--extras-v4-file`, `--extras-v6-file`, `--gobgp-exclude-file`, `--ocserv-exclude-file`, `--ocserv-mgmt-cidrs` (absolute path), `--manifest-key-file`
- `--target-output` (except stdout `-`), `--bgptools-output`, `--manifest-out`
- `.ref`, `.blob` and `.georoute-cache.lock` under both `--sources-cache-dir` and `--bgptools-cache-dir`
- Legacy `asns.csv` and `table.jsonl` paths under `--bgptools-cache-dir`

Both caches may share a directory. GeoRoute reserves `.georoute-cache.lock` in each cache directory.
Use a separate file for `--lock-file`. GeoRoute rejects hard links to the cache lock and symbolic links
in cache directory paths, including a link followed by `..`.

GeoRoute resolves relative paths from the physical working directory and compares absolute paths after
resolving symbolic links. For a new file, it resolves the nearest existing parent directory and appends
the missing components. GeoRoute rejects `..` after a missing directory. A collision reports both flags and exits
with code `2`. Broken links and resolution errors also stop startup.

If two or more artifacts share a physical directory, use ASCII file names that differ even when
compared without regard to case. This rule also applies through directory aliases. Keep
`--target-output`, `--manifest-out`, `--manifest-key-file`, `--last-success-file` and `--bgptools-output`
outside `--sources-cache-dir`, `--bgptools-cache-dir` and their subdirectories. The RIPE cache uses
a single file (`--cache-file`). Other artifacts may share its directory.

## Core, country, and FRR/nftables flags

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--version` | — | `false` | Print build version and exit 0. |
| `--country` | `GEOROUTE_COUNTRY` | `RU` | ISO-3166 alpha-2 country code (`^[A-Za-z]{2}$`). |
| `--source` | `GEOROUTE_SOURCE` | `ripe` | Prefix source: `ripe`, `ipintel`, `multi`, or comma-separated providers. |
| `--feed-url` | `GEOROUTE_FEED_URL` | RIPE Stat URL for `<CC>` | HTTPS RIPE Stat `country-resource-list` endpoint. |
| `--frr-conf` | `GEOROUTE_FRR_CONF` | `/etc/frr/frr.conf` | Path to FRR configuration file with marker comments. |
| `--frr-reload-mode` | `GEOROUTE_FRR_RELOAD_MODE` | `reload` | FRR apply strategy: `reload`, `incremental`, or `none`. |
| `--reload` | `GEOROUTE_RELOAD` | `true` | Execute FRR reload/incremental step on config change. |
| `--frr-reload-script` | `GEOROUTE_FRR_RELOAD_SCRIPT` | `/usr/lib/frr/frr-reload.py` | Path to `frr-reload.py` (auto-detects `/usr/libexec/frr/frr-reload.py`). |
| `--vtysh-binary` | `GEOROUTE_VTYSH_BINARY` | `/usr/bin/vtysh` | Path to `vtysh` for `-C` syntax checks and `incremental` batches. |
| `--route-map` | `GEOROUTE_ROUTE_MAP` | `MARK-<CC>-EXIT` | FRR route-map attached to generated `network` lines. |
| `--marker-prefix` | `GEOROUTE_MARKER_PREFIX` | `<CC>-FEED` | Marker stem (`! BEGIN-<STEM>-V4` / `! END-<STEM>-V4`). |
| `--nft` | `GEOROUTE_NFT` | `true` | Atomically replace `inet pbr` sets via `nft -f -`. |
| `--nft-binary` | `GEOROUTE_NFT_BINARY` | `/usr/sbin/nft` | Path to `nft` executable. |
| `--nft-set-v4` | `GEOROUTE_NFT_SET_V4` | `<cc>_v4` | IPv4 interval set name in `inet pbr` (must differ from v6). |
| `--nft-set-v6` | `GEOROUTE_NFT_SET_V6` | `<cc>_v6` | IPv6 interval set name in `inet pbr` (must differ from v4). |
| `--lock-file` | `GEOROUTE_LOCK_FILE` | `/run/georoute-<cc>.lock` | Per-country non-blocking exclusive `flock(2)` file. |
| `--dry-run` | `GEOROUTE_DRY_RUN` | `false` | Validate, aggregate, and log a sample without disk or kernel writes. File downloads require a fresh cache entry. |
| `--force` | `GEOROUTE_FORCE` | `false` | Apply FRR update even when rendered block matches `frr.conf`. |

## Cache, extras, IP intelligence, and `bgp.tools` flags

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--cache-file` | `GEOROUTE_CACHE_FILE` | `/var/lib/georoute/feed-<cc>.json.gz` | CRC32-verified gzipped RIPE response cache for `5xx`/`408`/`429` fallback. |
| `--cache-refresh-ttl` | `GEOROUTE_CACHE_REFRESH_TTL` | `0` | Refresh interval for provider files, including MRT, `bgp.tools` and blocklists. Zero uses each source's default. RPKI VRPs always use `15m`. |
| `--allow-tls12-sources` | `GEOROUTE_ALLOW_TLS12_SOURCES` | `false` | Allow TLS 1.2 on legacy RIPE, provider and `bgp.tools` mirrors. The default minimum is TLS 1.3. |
| `--cache-max-stale-age` | `GEOROUTE_CACHE_MAX_STALE_AGE` | `168h` | Maximum snapshot age for RIPE and provider fallback, including RPKI VRPs. Zero disables fallback. |
| `--cache-max-age` | `GEOROUTE_CACHE_MAX_AGE` | unset | Legacy option. A positive duration sets both values. |
| `--extras-v4-file` | `GEOROUTE_EXTRAS_V4_FILE` | `""` | Operator IPv4 CIDR list (`#` comments, <= 1 MiB, `/0` forbidden). |
| `--extras-v6-file` | `GEOROUTE_EXTRAS_V6_FILE` | `""` | Operator IPv6 CIDR list (`#` comments, <= 1 MiB, `/0` forbidden). |
| `--ipintel-url` | `GEOROUTE_IPINTEL_URL` | `""` | HTTPS base URL when `--source=ipintel`. |
| `--ipintel-token-file` | `GEOROUTE_IPINTEL_TOKEN_FILE` | `""` | Regular `0600` bearer token file reloaded per cycle. |
| `--ipintel-ca-file` | `GEOROUTE_IPINTEL_CA_FILE` | `""` | Optional PEM CA bundle replacing system roots for `--source=ipintel`. |
| `--ipintel-blocklists` | `GEOROUTE_IPINTEL_BLOCKLISTS` | `""` | Comma-separated blocklist names subtracted from country prefixes. |
| `--bgptools-asns` | `GEOROUTE_BGPTOOLS_ASNS` | `""` | Comma-separated numeric origin ASNs to cross-check against `bgp.tools`. |
| `--bgptools-user-agent` | `GEOROUTE_BGPTOOLS_USER_AGENT` | `""` | Contact `User-Agent` (must contain `@` or `https://`). |
| `--bgptools-cache-dir` | `GEOROUTE_BGPTOOLS_CACHE_DIR` | `""` | Dedicated cache directory for `asns.csv` (default `24h`) and `table.jsonl` (default `2h`). |
| `--bgptools-output` | `GEOROUTE_BGPTOOLS_OUTPUT` | `""` | Candidate prefix file for single-source mode. |
| `--bgptools-merge` | `GEOROUTE_BGPTOOLS_MERGE` | `false` | Merge `bgp.tools` ASN candidates directly into the routing cover. |

GeoRoute writes the candidate file only after the main target succeeds. A failed check or `--dry-run`
leaves the previous file intact. Only `--bgptools-merge` adds candidates to the routing cover.
If the candidate write fails, the cycle fails and the main target remains updated.

Use either the two independent options or the legacy option.
Combining the legacy option with either new option causes a startup error, even across CLI and environment settings.
For the same option, the CLI takes precedence. Negative durations are invalid.
RIPE requests live data first. If the enabled cache cannot save the response, the cycle fails.
After HTTP `408`, `429`, `5xx` or a transient network failure, GeoRoute may serve a verified snapshot.
Age runs from publication or successful revalidation. A fallback never resets the age.
GeoRoute sends the stored `ETag` as `If-None-Match` and `Last-Modified` as `If-Modified-Since`.
A `304` requires the same valid generation. A missing or corrupt generation stops the refresh.
Retries use the longer of the linear delay and `Retry-After` (seconds or HTTP date), plus 1–256 ms of jitter.
If the wait cannot fit within `--run-timeout`, GeoRoute skips the retry and checks fallback eligibility.
The provider cache key includes a SHA-256 fingerprint of the credentials.
After rotating a token, refresh the cache before using `--dry-run`.

## Autonomous multi-source, API-key provider, and RPKI flags

See [data-sources.md](data-sources.md) for the authority ranking table and provider license attributions.

In `--dry-run` mode, use local files or fresh cache entries for file-based providers.
If an entry is missing, expired, or unusable, `georoute` stops before downloading the file.
Uncached requests such as `--bgpkit-collectors` also fail. Use `--mrt-sources` with a local dump instead.
Direct streams such as RIPE Stat and IPinfo ASN lookups still work without disk writes.

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--sources` | `GEOROUTE_SOURCES` | `""` | Comma-separated providers: `rir`, `ripe`, `ipinfo`, `iplocate`, `dbip`, `ip2location`, `geofeed`, `mrt`, `bgptools`, `ipintel`. |
| `--sources-cache-dir` | `GEOROUTE_SOURCES_CACHE_DIR` | `/var/lib/georoute/sources` | Required for file downloads, including uncached ones. Each download uses a private `.staging-*` subdirectory (`0700`). |
| `--rir-registries` | `GEOROUTE_RIR_REGISTRIES` | all 5 RIRs | Comma-separated RIRs (`ripencc,arin,apnic,lacnic,afrinic`). |
| `--rir-sources` | `GEOROUTE_RIR_SOURCES` | `""` | Explicit RIR delegated file paths or HTTPS URLs. |
| `--ipinfo-token-file` | `GEOROUTE_IPINFO_TOKEN_FILE` | `""` | Regular `0600` IPinfo API token file (`Bearer` auth). |
| `--ipinfo-url` | `GEOROUTE_IPINFO_URL` | `ipinfo_lite.csv.gz` | IPinfo CSV/CSV.GZ or JSONL/JSON.GZ URL or local path. |
| `--ipinfo-api-url` | `GEOROUTE_IPINFO_API_URL` | `https://ipinfo.io` | IPinfo REST API base URL for `/AS{asn}` and `/batch`. |
| `--ipinfo-asns` | `GEOROUTE_IPINFO_ASNS` | `""` | Comma-separated ASNs queried via IPinfo `/AS{asn}` or `/batch`. |
| `--ipinfo-batch-asns` | `GEOROUTE_IPINFO_BATCH_ASNS` | `false` | Add all ASNs discovered before BGP selection to `--ipinfo-asns`. IPinfo uses `GET /AS{asn}/json` for one ASN or `POST /batch?filter=1` for multiple ASNs. |
| `--iplocate-token-file` | `GEOROUTE_IPLOCATE_TOKEN_FILE` | `""` | Optional `0600` IPLocate API key file for daily commercial downloads. |
| `--iplocate-country-url` / `--iplocate-asn-url` | `GEOROUTE_IPLOCATE_*_URL` | daily URLs | IPLocate IP-to-Country and IP-to-ASN ZIP/CSV URLs or local paths. |
| `--iplocate-allow-open-fallback` | `GEOROUTE_IPLOCATE_ALLOW_OPEN_FALLBACK` | `true` | Fall back to IPLocate open CC BY 4.0 daily archive on lookup-only keys. |
| `--dbip-base-url` / `--dbip-country-url` / `--dbip-asn-url` | `GEOROUTE_DBIP_*` | `download.db-ip.com/free` | DB-IP Lite monthly base URL or explicit Country/City and ASN URLs. |
| `--ip2location-token-file` | `GEOROUTE_IP2LOCATION_TOKEN_FILE` | `""` | Regular `0600` IP2Location download token file. |
| `--ip2location-db` / `--ip2proxy-db` | `GEOROUTE_IP2LOCATION_DB` / `GEOROUTE_IP2PROXY_DB` | `DB1LITEIPV6` / `""` | IP2Location and IP2Proxy database codes or local ZIP/CSV paths. |
| `--geofeed-sources` | `GEOROUTE_GEOFEED_SOURCES` | `""` | Comma-separated RFC 8805 geofeed CSV paths or HTTPS URLs. |
| `--mrt-sources` / `--bgpkit-collectors` / `--bgpkit-broker-url` | `GEOROUTE_MRT_SOURCES` / `GEOROUTE_BGPKIT_*` | `""` | RFC 6396 `TABLE_DUMP_V2` MRT paths/URLs or RouteViews/RIPE RIS collector IDs. |
| `--bgptools-auto-country-asns` | `GEOROUTE_BGPTOOLS_AUTO_COUNTRY_ASNS` | `true` | Filter `bgp.tools` table by discovered national ASNs when `--bgptools-asns` is unset. |
| `--rpki-vrp-source` | `GEOROUTE_RPKI_VRP_SOURCE` | `""` | Routinator or `rpki-client` JSON VRP path/URL for RFC 6811 + RFC 7607 AS0 filtering. |
| `--asn-catalog` | `GEOROUTE_ASN_CATALOG` | `""` | Optional ASN classification catalog (JSON or CSV). |
| `--blocklist-sources` | `GEOROUTE_BLOCKLIST_SOURCES` | `""` | Comma-separated CIDR blocklist paths or HTTPS URLs subtracted fail-closed. |
| `--exclude-provider-types` | `GEOROUTE_EXCLUDE_PROVIDER_TYPES` | `""` | Comma-separated provider classes to block (`vpn,hosting,cloud,cdn,isp,mobile,enterprise,education`). |
| `--policy-by-provider` | `GEOROUTE_POLICY_BY_PROVIDER` | `false` | Derive policies `201` (ISP), `202` (cloud/hosting), `203` (CDN), and `block` (VPN). |
| `--gobgp-policy-filter` | `GEOROUTE_GOBGP_POLICY_FILTER` | `""` | Comma-separated routable policies (`201,202,203`) emitted to targets. |
| `--require-dfz-announced` | `GEOROUTE_REQUIRE_DFZ_ANNOUNCED` | `false` | Intersect final cover with DFZ-announced BGP prefixes from `mrt` or `bgptools`. |
| `--exclude-special-use` / `--exclude-documentation` / `--strict-ipv6-global` | `GEOROUTE_EXCLUDE_*` / `GEOROUTE_STRICT_IPV6_GLOBAL` | `false` | Subtract RFC 6890 bogons, RFC 5737/3849 doc ranges, and non-`2000::/3` IPv6 space. |

## Timeouts, daemon mode, and observability flags

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--run-timeout` | `GEOROUTE_RUN_TIMEOUT` | `5m` | Per-cycle wall-clock budget (enforced in both oneshot and daemon modes). |
| `--http-timeout` | `GEOROUTE_HTTP_TIMEOUT` | `60s` | Per-request timeout for RIPE Stat, providers and `bgp.tools`. |
| `--frr-reload-timeout` | `GEOROUTE_FRR_RELOAD_TIMEOUT` | `3m` | Execution budget for `frr-reload.py` or `vtysh -f`. |
| `--nft-timeout` | `GEOROUTE_NFT_TIMEOUT` | `30s` | Execution budget for `nft -f -`. |
| `--retry-attempts` | `GEOROUTE_RETRY_ATTEMPTS` | `3` | Total attempts per RIPE, provider or `bgp.tools` request. |
| `--retry-base-delay` | `GEOROUTE_RETRY_BASE_DELAY` | `2s` | Linear retry backoff base (`(attempt-1) * delay`). |
| `--refresh-interval` | `GEOROUTE_REFRESH_INTERVAL` | `0` | Internal daemon ticker (`>0` runs continuously; `0` runs once). |
| `--http-addr` | `GEOROUTE_HTTP_ADDR` | `""` | Daemon only. Use `127.0.0.1:9090`. Empty disables HTTP. |
| `--control-plane-http-addr` | `GEOROUTE_CONTROL_PLANE_HTTP_ADDR` | `""` | Loopback HTTPS address. |
| `--control-plane-grpc-addr` | `GEOROUTE_CONTROL_PLANE_GRPC_ADDR` | `""` | Loopback gRPC TLS address. |
| `--control-plane-uds-path` | `GEOROUTE_CONTROL_PLANE_UDS_PATH` | `""` | Absolute gRPC Unix socket path. |
| `--control-plane-uds-mode` | `GEOROUTE_CONTROL_PLANE_UDS_MODE` | `0600` | Unix socket mode (`0600` or `0660`). |
| `--control-plane-state-dir` | `GEOROUTE_CONTROL_PLANE_STATE_DIR` | `""` | Private state directory (0700). |
| `--control-plane-audience` | `GEOROUTE_CONTROL_PLANE_AUDIENCE` | `""` | Signed request audience. |
| `--control-plane-tls-cert` | `GEOROUTE_CONTROL_PLANE_TLS_CERT` | `""` | Server certificate chain (PEM). |
| `--control-plane-tls-key` | `GEOROUTE_CONTROL_PLANE_TLS_KEY` | `""` | Private TLS key (PEM). |
| `--control-plane-client-ca` | `GEOROUTE_CONTROL_PLANE_CLIENT_CA` | `""` | Optional CA file for mutual TLS. |
| `--control-plane-bootstrap-keys` | `GEOROUTE_CONTROL_PLANE_BOOTSTRAP_KEYS` | `""` | Initial administrator keys. |
| `--control-plane-secrets-dir` | `GEOROUTE_CONTROL_PLANE_SECRETS_DIR` | `""` | Directory for staged automation secrets. |
| `--control-plane-recover-keys` | `GEOROUTE_CONTROL_PLANE_RECOVER_KEYS` | `""` | Replace administrator keys offline and exit. |
| `--enable-pprof` | `GEOROUTE_ENABLE_PPROF` | `false` | Serve `/debug/pprof/` only on a loopback `--http-addr`. |
| `--last-success-file` | `GEOROUTE_LAST_SUCCESS_FILE` | `/var/lib/georoute/last-success-<cc>` | Atomic timestamp marker checked by `/ready`. |
| `--ready-max-age` | `GEOROUTE_READY_MAX_AGE` | `24h` | Maximum `last-success` age before `/ready` returns HTTP `503`. |
| `--log-format` | `GEOROUTE_LOG_FORMAT` | `text` | Log encoding on stderr: `text` or `json`. |
| `--otlp-endpoint` | `GEOROUTE_OTLP_ENDPOINT` | — | Collector URL. Use HTTPS with TLS 1.3. Omit the path for gRPC. |
| `--otlp-protocol` | `GEOROUTE_OTLP_PROTOCOL` | `grpc` | Transport, grpc or http. |
| `--otlp-ca-file` | `GEOROUTE_OTLP_CA_FILE` | — | PEM trust bundle, at most 256 KiB. |
| `--otlp-client-cert-file` | `GEOROUTE_OTLP_CLIENT_CERT_FILE` | — | PEM client certificate chain, at most 64 KiB. Supply the key too. |
| `--otlp-client-key-file` | `GEOROUTE_OTLP_CLIENT_KEY_FILE` | — | Owner-only client key, mode 0600, at most 64 KiB. |
| `--otlp-headers-file` | `GEOROUTE_OTLP_HEADERS_FILE` | — | Owner-only key=value file, mode 0600, at most 4 KiB. |
| `--otlp-insecure` | `GEOROUTE_OTLP_INSECURE` | `false` | Required for plaintext HTTP. Incompatible with HTTPS and TLS files. |
| `--otlp-timeout` | `GEOROUTE_OTLP_TIMEOUT` | `5s` | Export timeout from 100 ms to 60 s. |
| `--otlp-metric-interval` | `GEOROUTE_OTLP_METRIC_INTERVAL` | `30s` | Metric interval from 1 s to 1 h. |
| `--otlp-queue-size` | `GEOROUTE_OTLP_QUEUE_SIZE` | `256` | Capacity of each span and log queue, 16 to 4096 records. |
| `--otlp-service-name` | `GEOROUTE_OTLP_SERVICE_NAME` | `georoute` | Resource service name, 1 to 128 printable ASCII characters. |
| `--log-level` | `GEOROUTE_LOG_LEVEL` | `info` | Minimum level: `debug`, `info`, `warn`, or `error`. |

HTTP/REST and gRPC over TLS 1.3 and gRPC over UDS are available. All three listeners are off by default. The operator CLI [`grctl`](specs/grctl-cli.md) (#60, #61) is available on `main`.

Set a positive `--refresh-interval`, `--control-plane-state-dir` and `--control-plane-audience`. Use loopback addresses for `--control-plane-http-addr` and `--control-plane-grpc-addr`. Either TCP listener requires `--control-plane-tls-cert` and `--control-plane-tls-key`. Use `--control-plane-bootstrap-keys` on first start. Set `--control-plane-client-ca` to require client certificates. Stage automation keys in `--control-plane-secrets-dir`.

For UDS alone, set `--control-plane-uds-path` to an absolute path without symlinks. No TLS files are required. On Linux and Darwin the peer UID must match the daemon’s effective UID, even with `--control-plane-uds-mode=0660`. Sign every request. All listeners share keys, rate limits and idempotency records.

A nonempty `--http-addr` requires a port and a positive `--refresh-interval`. Omit the address for a oneshot run.
With `--enable-pprof`, specify an address in `127.0.0.0/8`, `[::1]` or the literal `localhost` with a numeric port.
GeoRoute binds `localhost` to `127.0.0.1` without DNS. It rejects empty addresses, wildcards and other names.
Invalid combinations exit with code `2` before the first cycle.

## Circuit breaker

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--circuit-breaker` | `GEOROUTE_CIRCUIT_BREAKER` | `false` | Enable the guard for the selected target. |
| `--circuit-breaker-state-dir` | `GEOROUTE_CIRCUIT_BREAKER_STATE_DIR` | `/var/lib/georoute/circuit-breaker` | Directory with one baseline file per key. |
| `--circuit-breaker-max-drop-ratio` | `GEOROUTE_CIRCUIT_BREAKER_MAX_DROP_RATIO` | `1/10` | Largest allowed share of removed addresses, within `[0, 1]`. |
| `--circuit-breaker-max-churn-ratio` | `GEOROUTE_CIRCUIT_BREAKER_MAX_CHURN_RATIO` | `""` | Largest allowed share of changed addresses. Empty disables this limit. |
| `--circuit-breaker-max-baseline-age` | `GEOROUTE_CIRCUIT_BREAKER_MAX_BASELINE_AGE` | `0` | Largest allowed baseline age. `0` disables this limit. |
| `--circuit-breaker-cold-start` | `GEOROUTE_CIRCUIT_BREAKER_COLD_START` | `fail` | Behavior without a baseline: `seed` or `fail`. |
| `--circuit-breaker-override` | `GEOROUTE_CIRCUIT_BREAKER_OVERRIDE` | `false` | Commit a tripped candidate and keep the trip reason in logs and metrics. |

Set the subordinate options only when the breaker is enabled. Use exact `num/den` ratios.
An empty churn ratio disables that limit. The state directory must be private (`0700`).
Keep artifacts and keys outside it. Neither cache directory may contain it or be nested inside it.
Use `--circuit-breaker-override` only with `--refresh-interval=0`. Invalid combinations exit with code `2`.
The `--force` flag affects only FRR reloads.

See [baseline creation and recovery](circuit-breaker.md) and [decision logs and metrics](observability.md).

## Target adapters, GoBGP manifests, diffing, and IOS XE flags

| Flag | Default | Supported target / mode | Purpose |
|---|---|---|---|
| `--target` | `frr` | `frr`, `file`, `gobgp-feed`, `iosxe`, `ocserv` | Output adapter selection. |
| `--mode` / `--target-mode` | `apply` | `frr`: `apply`; `file`/`gobgp-feed`/`ocserv`: `render`; `iosxe`: `render\|apply` | Execution mode validated fail-closed at startup. |
| `--target-output` | `-` | `render` targets | File path. Use `-` for stdout only without `--manifest-out`. |
| `--gobgp-community` | `""` | `gobgp-feed` | Comma-separated canonical `uint16:uint16` communities. |
| `--gobgp-local-pref` | `""` | `gobgp-feed` | Decimal `uint32` BGP local preference. |
| `--gobgp-next-hop` | `""` | `gobgp-feed` | IPv4 or IPv6 next-hop matching `--gobgp-family`. |
| `--gobgp-family` | `all` | `gobgp-feed` | Address family filter: `all`, `ipv4`, or `ipv6`. |
| `--gobgp-exclude-file` | `""` | `gobgp-feed` | Mandatory protected CIDR file subtracted before emission. |
| `--manifest-out` | `""` | `gobgp-feed`, `ocserv` | Path to the signed manifest. |
| `--manifest-key-file` | `""` | sign / verify | Regular `0600` file with 64 hex chars (overrides `GEOROUTE_MANIFEST_KEY_HEX`). |
| `--verify-manifest` / `--verify-feed` | `""` | offline verify | Authenticate the feed against manifest and exit. |
| `--diff-prev` / `--diff-next` / `--max-drop-ratio` | `""` | offline diff | Emit exact canonical CIDR set diff JSON and enforce `num/den` drop cap. |
| `--iosxe-prefix-list` / `--iosxe-route-map` | derived | `iosxe` | IOS XE `ip prefix-list` (`PL-GEOROUTE-<CC>-V4`) and `route-map` names. |
| `--iosxe-replace-prefix-list` | `false` | `iosxe` | Remove each selected list before recreating it. |
| `--iosxe-route-map-seq` / `--iosxe-route-map-deny-seq` | `10` / `9999` | `iosxe` | Permit and explicit deny sequence numbers (`permit < deny`). |
| `--iosxe-static-next-hop` / `--iosxe-bgp-as` | `""` | `iosxe` | Optional IPv4 static-route origin + `redistribute static` BGP stanza. |
| `--iosxe-static-route-map` / `--iosxe-static-route-name` / `--iosxe-static-tag` | derived / `0` | `iosxe` | Static redistribution route-map, route name, and numeric tag. |
| `--iosxe-vrf-leak-route-map` / `--iosxe-vrf-leak-route-map-seq` | `""` / `20` | `iosxe` | Optional permit sequence for VRF route leaking. |
| `--iosxe-apply-max-prefixes` | `100` | `iosxe` (`apply`) | Safety cap on IPv4 prefixes pushed over SSH. |
| `--iosxe-ssh-host` / `--iosxe-ssh-port` / `--iosxe-ssh-user` | `""` / `22` / `""` | `iosxe` | Router SSH endpoint and username. |
| `--iosxe-ssh-key-file` / `--iosxe-known-hosts-file` | `""` | `iosxe` (`apply`) | Mandatory `0600` private key and `known_hosts` verification file. |
| `--iosxe-ssh-timeout` / `--iosxe-save-config` | `30s` / `false` | `iosxe` (`apply`) | SSH session timeout and post-check `write memory` toggle. |
| `--iosxe-revert-timer` / `GEOROUTE_IOSXE_REVERT_TIMER` | `5` | `iosxe` (`apply`) | Automatic rollback timer in minutes, from 1 to 120. |
| `--iosxe-unsafe-no-revert-timer` / `GEOROUTE_IOSXE_UNSAFE_NO_REVERT_TIMER` | `false` | `iosxe` (`apply`) | Emergency override. Omit the explicit timer when enabled. |

### ocserv profile

Use `--target=ocserv --mode=render`. See the [profile specification](specs/ocserv-split-tunnel.md).

| Flag | Environment variable | Default | Constraint | Purpose |
|---|---|---|---|---|
| `--ocserv-group` | `GEOROUTE_OCSERV_GROUP` | `""` | Required. `^[a-z0-9][a-z0-9._-]{0,63}$` | Sets the group name |
| `--ocserv-family` | `GEOROUTE_OCSERV_FAMILY` | `all` | `all`, `ipv4` or `ipv6` | Selects the address families |
| `--ocserv-exclude-file` | `GEOROUTE_OCSERV_EXCLUDE_FILE` | `""` | Required. Canonical CIDR file that is not empty | Supplies the `exclude` set |
| `--ocserv-mgmt-cidrs` | `GEOROUTE_OCSERV_MGMT_CIDRS` | `""` | Comma-separated canonical CIDRs or an absolute file path | Supplies the `mgmt` set |
| `--ocserv-max-routes` | `GEOROUTE_OCSERV_MAX_ROUTES` | None | Required integer greater than `0` | Limits the total number of `route =` lines |
| `--ocserv-max-no-routes` | `GEOROUTE_OCSERV_MAX_NO_ROUTES` | `64` | Integer greater than `0` | Limits the total number of `no-route =` lines |

### GoBGP Schema v2

To publish, set `--target=gobgp-feed`, `--mode=render`, `--gobgp-local-pref` and `--gobgp-exclude-file`. Replace `--gobgp-community` and `--gobgp-next-hop` with the [Schema v2](specs/gobgp-feed-schema-v2.md) options.

| Flag | Variable | Rule |
|---|---|---|
| `--gobgp-schema-version` | `GEOROUTE_GOBGP_SCHEMA_VERSION` | Default `1`, Schema v2 = `2` |
| `--gobgp-format` | `GEOROUTE_GOBGP_FORMAT` | Default `json`, `ndjson` only for v2 |
| `--gobgp-community-asn` | `GEOROUTE_GOBGP_COMMUNITY_ASN` | Required ASN `1..65534` |
| `--gobgp-next-hop-v4` | `GEOROUTE_GOBGP_NEXT_HOP_V4` | Required for `ipv4` and `all` |
| `--gobgp-next-hop-v6` | `GEOROUTE_GOBGP_NEXT_HOP_V6` | Required for `ipv6` and `all` |
| `--gobgp-policy-next-hops` | `GEOROUTE_GOBGP_POLICY_NEXT_HOPS` | At most one address per policy and published family, for example `202=192.0.2.1,203=2001:db8::1` |

RIPE assigns policy `201`. The `--gobgp-policy-filter` selection retains empty groups. With Schema v2 and a single source, `--gobgp-policy-filter` must include policy `201` when you use extras. Use [offline diff](manifest-and-diff.md) to compare two feeds.

### Signed GoBGP output

With `--manifest-out`, set `--target-output` to a separate file. If you omit the path or specify `-`,
GeoRoute exits with code `2` before writing files or stdout. Use one writer per pair or share `--lock-file`.
The feed directory must support hard links for rollback. The two files may reside in different directories.

Run `--verify-manifest` with `--verify-feed` before import. If verification fails during an update,
discard the read and verify the entire pair again after publication. Import only the verified snapshot.
See [publication and recovery](security/threat-model.md).

### IOS XE configuration generation

Use `--mode=render` for IPv6 or both families. Until #31, SSH `--mode=apply` supports IPv4 only.
Selecting `ipv6` or `all` in apply mode exits with code `2` before connecting.

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--iosxe-family` | `GEOROUTE_IOSXE_FAMILY` | `ipv4` | Render `ipv4`, `ipv6` or `all`. |
| `--iosxe-prefix-list-v6` | `GEOROUTE_IOSXE_PREFIX_LIST_V6` | `PL-GEOROUTE-<CC>-V6` | IPv6 prefix-list name. |
| `--iosxe-route-map-v6` | `GEOROUTE_IOSXE_ROUTE_MAP_V6` | `RM-GEOROUTE-<CC>-V6-OUT` | Outbound IPv6 route-map. |
| `--iosxe-static-next-hop-v6` | `GEOROUTE_IOSXE_STATIC_NEXT_HOP_V6` | `""` | Global unicast IPv6 next hop without a zone for `ipv6 route`. |
| `--iosxe-static-route-map-v6` | `GEOROUTE_IOSXE_STATIC_ROUTE_MAP_V6` | `RM-GEOROUTE-<CC>-V6-STATIC` | IPv6 static redistribution policy. |
| `--iosxe-static-route-name-v6` | `GEOROUTE_IOSXE_STATIC_ROUTE_NAME_V6` | `GEOROUTE_<CC>_V6` | Name for IPv6 static routes. |
| `--iosxe-vrf-leak-route-map-v6` | `GEOROUTE_IOSXE_VRF_LEAK_ROUTE_MAP_V6` | `""` | Route-map for IPv6 VRF imports. |
| `--iosxe-exclude-file` | `GEOROUTE_IOSXE_EXCLUDE_FILE` | `""` | IPv4 and IPv6 exclusion file. |
| `--iosxe-mgmt-cidrs` | `GEOROUTE_IOSXE_MGMT_CIDRS` | `""` | Comma-separated management CIDRs or an absolute file path. |

Omit unused settings in this table. Explicit empty values are invalid. Each file must contain at least one canonical CIDR, one per line.
GeoRoute subtracts these networks and the literal IP in `--iosxe-ssh-host` (`/32` or `/128`) before rendering and checking the circuit breaker.
For DNS names, supply the management networks explicitly with `--iosxe-mgmt-cidrs`.

Use distinct object names for IPv4 and IPv6. Each nonempty family gets a separate prefix-list with a final deny.
The `--iosxe-replace-prefix-list` flag prepends a removal command to each list.
With `--iosxe-bgp-as`, one BGP block contains a section for each selected nonempty family.

### IOS XE apply and verification

Reserve the prefix-list and static route name for one feed. Apply removes obsolete routes with that exact name,
including the last routes when you disable the static next hop. A different name leaves the old routes unmanaged.
Schedule a maintenance window and prevent concurrent changes. SSH apply supports IPv4 only.
Transactional apply is the default. Configure `archive` on the IOS XE router.
After reading the configuration, GeoRoute runs `show archive` and `show archive config rollback timer`.
GeoRoute supports two IOS XE 17.x `show archive` formats.

- Exactly one line must read `The next archive file will be named <scheme>:<name>`.
  The scheme contains one or more characters from `[A-Za-z0-9_-]`.
  The name or path after the colon must be nonempty and contain no whitespace or control characters.
- A local archive can report `The maximum archive configurations allowed is 10.`.
  Configuration Versioning and remote archives can omit this line.
  If present, the limit must be a positive decimal integer followed by a period.
  Duplicate fields block apply, even on indented lines.

`show archive config rollback timer` must return exactly one status line matching
`%No Rollback Confirmed Change pending`. Omitting `%` or adding a space after it fails the check.
GeoRoute rejects active timer details, `Archive feature not enabled` and any other diagnostic
starting with `%`, `[Failed]` or `Failed`.

GeoRoute starts with `configure terminal revert timer N`. If SSH fails or the CLI rejects a command during apply,
GeoRoute leaves the timer alone because it may belong to another operator. Unconfirmed changes expire on the router.
Only after a clean apply and a failed configuration check does GeoRoute attempt `configure revert now` within five seconds.
Apply, verification, confirmation and both final checks share a deadline 15 seconds before timer expiry.
An earlier cycle deadline wins.

Use `--iosxe-unsafe-no-revert-timer` only in an emergency.
GeoRoute logs a warning and uses `configure terminal` without the archive probe, timer or confirmation.
A failure can leave changes in the running configuration. Independent verification remains mandatory.

1. GeoRoute reads the running configuration over SSH. It rejects malformed entries in the managed list before any change.
   Each entry needs a unique positive sequence number, `permit` or `deny`, and an IPv4 network.
   Only the generated tail deny allows `le 32`. GeoRoute rebuilds the list if it finds obsolete entries.
   The replacement flag forces a rebuild. Offline render has no device state and cannot remove obsolete routes.
2. GeoRoute removes obsolete named routes and applies the candidate. A separate SSH session reads the configuration again.
   Command echoes cannot confirm an update. The response must include the final `end`.
3. Every prefix, sequence number, tail deny, named route, next hop and tag must match the candidate.
   For a static next hop or BGP, the entire static route-map must match, including all clauses and subcommands.
   GeoRoute checks the required outbound and VRF clauses and allows other clauses in those maps.
   With BGP, the configured ASN must redistribute static routes through the static route-map in the IPv4 address family.
4. After verification succeeds, GeoRoute sends `configure confirm` within the transaction deadline.
   In separate SSH sessions, GeoRoute checks that the timer is idle and compares the running configuration with the candidate again.
   If confirmation fails or its outcome is uncertain, GeoRoute skips the save and preserves the circuit breaker baseline.
5. With `--iosxe-save-config`, GeoRoute runs `write memory` after both final checks or after verification in emergency mode.
   The final response must be `[OK]`. If the router shows prompts or echoes commands, `write memory` must precede `[OK]`.
   A diagnostic line starting with `%` stops the operation. A `%` inside a description is allowed.

Each SSH session shares an 8 MiB limit across stdout and stderr. Overflow fails the operation.
The 30s default timeout covers each connection, channel open, PTY request, shell startup and command run.
An earlier cycle deadline takes precedence.

## Prometheus metrics and exit codes

If the HTTP server cannot bind or stops unexpectedly, GeoRoute cancels work and exits with code `1`.
If writing `last-success` fails, the cycle fails and `georoute_last_success_unixtime` does not advance.
A oneshot run exits with code `1`. The daemon retries on the next tick.

With `--http-addr`, the daemon exposes three HTTP probes.

- `/live` returns `200` from startup, including during source, cycle and marker errors. It returns `503` only during HTTP server shutdown.
- `/ready` and `/readyz` return `200` only after a successful cycle in this process with a fresh `last-success` marker.
  They return `503` before the first success, when the marker is missing, invalid or stale, and during shutdown.
  A failed cycle or marker write keeps both probes at `503` until the next successful cycle, even with a fresh marker.

The daemon exposes the following Prometheus metrics at `/metrics`.

- `georoute_runs_total{country, result}` (`success` | `error`)
- `georoute_provider_cache_stale_total{provider}` — verified stale snapshots served, excluding successful revalidations
- `georoute_fetches_total{country, source, result}` (`fresh` | `cache` | `ipintel`)
- `georoute_circuit_breaker_trips_total{country, target, family, policy, reason}`
- `georoute_nft_applies_total{country, result}`
- `georoute_frr_reloads_total{country, result}` (`success` | `error` | `rolled_back`)
- `georoute_skipped_overlap_total{country}` and `georoute_degraded_sources_total{country, source, reason}`
- `georoute_prefixes{country, family, source}` (`ripe` | `ipintel` | `extras` | `merged`)
- `georoute_last_success_unixtime{country}` and `georoute_cache_age_seconds{country}`
- histograms `georoute_run_duration_seconds{country, result}`, `georoute_fetch_duration_seconds`, `georoute_nft_apply_duration_seconds`, `georoute_frr_reload_duration_seconds`

GeoRoute exits with `0` on success, `1` on runtime, artifact or policy failure, and `2` on CLI syntax,
environment binding or startup validation errors.
