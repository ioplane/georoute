---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Configuration and CLI reference

This reference documents every command-line flag, `GEOROUTE_*` environment variable, HTTP endpoint, Prometheus metric, and exit code of `georoute`.

## Precedence rules

1. Explicit CLI flags (`--<flag>=<value>`) take highest precedence.
2. Unvisited flags fall back to `GEOROUTE_<FLAG_NAME>` (hyphens replaced with underscores, uppercase). Empty environment variables (`""`) are ignored so systemd `EnvironmentFile` templates never overwrite defaults.
3. Unset country-dependent parameters derive automatically from `--country` (`<CC>` uppercase, `<cc>` lowercase).

## Core, country, and FRR/nftables flags

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--version` | — | `false` | Print build version and exit 0. |
| `--country` | `GEOROUTE_COUNTRY` | `RU` | ISO-3166 alpha-2 country code (`^[A-Za-z]{2}$`). |
| `--source` | `GEOROUTE_SOURCE` | `ripe` | Prefix source: `ripe` or `ipintel`. |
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
| `--dry-run` | `GEOROUTE_DRY_RUN` | `false` | Fetch, validate, aggregate, and log sample without disk or kernel writes. |
| `--force` | `GEOROUTE_FORCE` | `false` | Apply FRR update even when rendered block matches `frr.conf`. |

## Cache, extras, IP intelligence, and `bgp.tools` flags

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--cache-file` | `GEOROUTE_CACHE_FILE` | `/var/lib/georoute/feed-<cc>.json.gz` | CRC32-verified gzipped RIPE response cache for `5xx`/`408`/`429` fallback. |
| `--cache-max-age` | `GEOROUTE_CACHE_MAX_AGE` | `168h` (7d) | Maximum accepted cache age during upstream outage. |
| `--extras-v4-file` | `GEOROUTE_EXTRAS_V4_FILE` | `""` | Operator IPv4 CIDR list (`#` comments, <= 1 MiB, `/0` forbidden). |
| `--extras-v6-file` | `GEOROUTE_EXTRAS_V6_FILE` | `""` | Operator IPv6 CIDR list (`#` comments, <= 1 MiB, `/0` forbidden). |
| `--ipintel-url` | `GEOROUTE_IPINTEL_URL` | `""` | HTTPS base URL when `--source=ipintel`. |
| `--ipintel-token-file` | `GEOROUTE_IPINTEL_TOKEN_FILE` | `""` | Regular `0600` bearer token file reloaded per cycle. |
| `--ipintel-ca-file` | `GEOROUTE_IPINTEL_CA_FILE` | `""` | Optional PEM CA bundle replacing system roots for `--source=ipintel`. |
| `--ipintel-blocklists` | `GEOROUTE_IPINTEL_BLOCKLISTS` | `""` | Comma-separated blocklist names subtracted from country prefixes. |
| `--bgptools-asns` | `GEOROUTE_BGPTOOLS_ASNS` | `""` | Comma-separated numeric origin ASNs to cross-check against `bgp.tools`. |
| `--bgptools-user-agent` | `GEOROUTE_BGPTOOLS_USER_AGENT` | `""` | Contact `User-Agent` (must contain `@` or `https://`). |
| `--bgptools-cache-dir` | `GEOROUTE_BGPTOOLS_CACHE_DIR` | `""` | Dedicated cache directory for `asns.csv` (24h) and `table.jsonl` (2h). |
| `--bgptools-output` | `GEOROUTE_BGPTOOLS_OUTPUT` | `""` | Candidate extras output path. |
| `--bgptools-merge` | `GEOROUTE_BGPTOOLS_MERGE` | `false` | Merge `bgp.tools` ASN candidates directly into the routing cover. |

## Timeouts, daemon mode, and observability flags

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--run-timeout` | `GEOROUTE_RUN_TIMEOUT` | `5m` | Per-cycle wall-clock budget (enforced in both oneshot and daemon modes). |
| `--http-timeout` | `GEOROUTE_HTTP_TIMEOUT` | `60s` | Per-request HTTP timeout for RIPE Stat and `bgp.tools`. |
| `--frr-reload-timeout` | `GEOROUTE_FRR_RELOAD_TIMEOUT` | `3m` | Execution budget for `frr-reload.py` or `vtysh -f`. |
| `--nft-timeout` | `GEOROUTE_NFT_TIMEOUT` | `30s` | Execution budget for `nft -f -`. |
| `--retry-attempts` | `GEOROUTE_RETRY_ATTEMPTS` | `3` | RIPE Stat fetch attempts before cache fallback. |
| `--retry-base-delay` | `GEOROUTE_RETRY_BASE_DELAY` | `2s` | Linear retry backoff base (`(attempt-1) * delay`). |
| `--refresh-interval` | `GEOROUTE_REFRESH_INTERVAL` | `0` | Internal daemon ticker (`>0` runs continuously; `0` runs once). |
| `--http-addr` | `GEOROUTE_HTTP_ADDR` | `""` | Listen address for `/live`, `/ready`, `/metrics` (use `127.0.0.1:<port>`). |
| `--enable-pprof` | `GEOROUTE_ENABLE_PPROF` | `false` | Mount `/debug/pprof/*` on `--http-addr` (disabled by default). |
| `--last-success-file` | `GEOROUTE_LAST_SUCCESS_FILE` | `/var/lib/georoute/last-success-<cc>` | Atomic timestamp marker checked by `/ready`. |
| `--ready-max-age` | `GEOROUTE_READY_MAX_AGE` | `24h` | Maximum `last-success` age before `/ready` returns HTTP `503`. |
| `--log-format` | `GEOROUTE_LOG_FORMAT` | `text` | Log encoding on stderr: `text` or `json`. |
| `--log-level` | `GEOROUTE_LOG_LEVEL` | `info` | Minimum level: `debug`, `info`, `warn`, or `error`. |

## Target adapters, GoBGP manifests, diffing, and IOS XE flags

| Flag | Default | Supported target / mode | Purpose |
|---|---|---|---|
| `--target` | `frr` | `frr`, `file`, `gobgp-feed`, `iosxe` | Output adapter selection. |
| `--mode` / `--target-mode` | `apply` | `frr`: `apply`; `file`/`gobgp-feed`: `render`; `iosxe`: `render\|apply` | Execution mode validated fail-closed at startup. |
| `--target-output` | `-` | `render` targets | Output file path (atomic write) or `-` for stdout. |
| `--gobgp-community` | `""` | `gobgp-feed` | Comma-separated canonical `uint16:uint16` communities. |
| `--gobgp-local-pref` | `""` | `gobgp-feed` | Decimal `uint32` BGP local preference. |
| `--gobgp-next-hop` | `""` | `gobgp-feed` | IPv4 or IPv6 next-hop matching `--gobgp-family`. |
| `--gobgp-family` | `all` | `gobgp-feed` | Address family filter: `all`, `ipv4`, or `ipv6`. |
| `--gobgp-exclude-file` | `""` | `gobgp-feed` | Mandatory protected CIDR file subtracted before emission. |
| `--manifest-out` | `""` | `gobgp-feed` | Output path for RFC 8785 + HKDF-SHA-256 signed manifest. |
| `--manifest-key-file` | `""` | sign / verify | Regular `0600` file with 64 hex chars (overrides `GEOROUTE_MANIFEST_KEY_HEX`). |
| `--verify-manifest` / `--verify-feed` | `""` | offline verify | Authenticate feed JSON against manifest and exit. |
| `--diff-prev` / `--diff-next` / `--max-drop-ratio` | `""` | offline diff | Emit exact canonical CIDR set diff JSON and enforce `num/den` drop cap. |
| `--iosxe-prefix-list` / `--iosxe-route-map` | derived | `iosxe` | IOS XE `ip prefix-list` (`PL-GEOROUTE-<CC>-V4`) and `route-map` names. |
| `--iosxe-replace-prefix-list` | `false` | `iosxe` | Prepend `no ip prefix-list <name>` for idempotent full replacement. |
| `--iosxe-route-map-seq` / `--iosxe-route-map-deny-seq` | `10` / `9999` | `iosxe` | Permit and explicit deny sequence numbers (`permit < deny`). |
| `--iosxe-static-next-hop` / `--iosxe-bgp-as` | `""` | `iosxe` | Optional IPv4 static-route origin + `redistribute static` BGP stanza. |
| `--iosxe-static-route-map` / `--iosxe-static-route-name` / `--iosxe-static-tag` | derived / `0` | `iosxe` | Static redistribution route-map, route name, and numeric tag. |
| `--iosxe-vrf-leak-route-map` / `--iosxe-vrf-leak-route-map-seq` | `""` / `20` | `iosxe` | Optional permit sequence for VRF route leaking. |
| `--iosxe-apply-max-prefixes` | `100` | `iosxe` (`apply`) | Safety cap on IPv4 prefixes pushed over SSH. |
| `--iosxe-ssh-host` / `--iosxe-ssh-port` / `--iosxe-ssh-user` | `""` / `22` / `""` | `iosxe` (`apply`) | Router SSH endpoint and username. |
| `--iosxe-ssh-key-file` / `--iosxe-known-hosts-file` | `""` | `iosxe` (`apply`) | Mandatory `0600` private key and `known_hosts` verification file. |
| `--iosxe-ssh-timeout` / `--iosxe-save-config` | `30s` / `false` | `iosxe` (`apply`) | SSH session timeout and post-check `write memory` toggle. |

## Prometheus metrics and exit codes

When `--http-addr` is set, `/metrics` exports:

- `georoute_runs_total{country, result}` (`success` | `error`)
- `georoute_fetches_total{country, source, result}` (`fresh` | `cache` | `ipintel`)
- `georoute_nft_applies_total{country, result}`
- `georoute_frr_reloads_total{country, result}` (`success` | `error` | `rolled_back`)
- `georoute_skipped_overlap_total{country}`
- `georoute_prefixes{country, family, source}` (`ripe` | `ipintel` | `extras` | `merged`)
- `georoute_last_success_unixtime{country}` and `georoute_cache_age_seconds{country}`
- `georoute_fetch_duration_seconds`, `georoute_nft_apply_duration_seconds`, `georoute_frr_reload_duration_seconds`

Exit codes: `0` on clean execution or verified artifact, `1` on runtime/validation/policy failure, `2` on CLI flag syntax error.
