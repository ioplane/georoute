# Changelog

All notable changes to GeoRoute are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.2.1](https://github.com/ioplane/georoute/compare/v2.2.0...v2.2.1) (2026-12-27)

### Fixed

- In `.goreleaser.yml`, the `dockers_v2.tags` condition for `latest` now uses the documented GoReleaser v2 field `.Prerelease` instead of `.IsPrerelease`. This restores OCI image publishing for both stable and prerelease tags.
- Before tagging a release, `cmd/repoquality` checks `.goreleaser.yml`. The `internal/repoquality` package decodes YAML scalars and statically validates each template’s AST with `text/template/parse`. The check fails on decoding errors and rejects unknown fields, nested field chains, `with`, `range`, `index`, `call` and named template definitions.

## [2.2.0](https://github.com/ioplane/georoute/compare/v2.1.0...v2.2.0) (2026-12-27)

### Added

- `--sources` combines delegated data from all five RIRs, RIPE Stat and RFC 8805 geofeeds. RIPE Stat requests include `sourceapp=ioplane-georoute`.
- `internal/providers` supports DB-IP Lite and API keys for IPinfo, IPLocate and IP2Location/IP2Proxy. IPinfo also supports individual and batch ASN queries.
- `internal/provenance` resolves overlapping ranges by source priority and prefix length. It separates ISP, hosting and CDN routes and excludes blocked ranges.
- GeoRoute cross-checks ASNs and prefixes against `bgp.tools`. It reads MRT `TABLE_DUMP_V2` snapshots from local files or collectors discovered through BGPKIT Broker.
- `--require-dfz-announced` requires a matching DFZ announcement. With RPKI VRPs, GeoRoute checks each `(Prefix, OriginASN)` pair before aggregation. One `Valid` or `NotFound` origin suffices.
- `--source=ipintel` fetches bounded snapshots over TLS 1.3, detects repeated cursors and verifies blocklist subtraction at interval boundaries. Each cycle reloads the `0600` token file and clears the token buffer on exit.
- `--target=file --mode=render` writes plain IPv4 CIDRs, one per line. `--target=gobgp-feed --mode=render` filters address families, subtracts protected prefixes and verifies the minimal cover. `SOURCE_DATE_EPOCH` makes JSON timestamps reproducible.
- Offline manifest signing and verification use RFC 8785 JCS, HKDF-SHA-256 and HMAC-SHA-256. `--diff-prev` and `--diff-next` compare IPv4 and IPv6 CIDR sets with arbitrary precision. `--max-drop-ratio` limits address loss.
- `--circuit-breaker` guards FRR, GoBGP, file and IOS XE updates, including IPIntel feeds. It uses `cover.Diff` to block excessive address loss or churn. After a successful update, it saves the JCS baseline atomically in a private directory.
- `georoute_circuit_breaker_trips_total` counts trips by reason, including those bypassed with `--circuit-breaker-override` in one-shot runs.
- `--frr-reload-mode=incremental` applies BGP changes per VRF, adds prefixes before withdrawing old ones and rolls back partial batches. GeoRoute locates `frr-reload.py` automatically on OEL and RHEL.
- `--target=iosxe` renders Cisco IOS XE IPv4 configurations with static route origination and a `permit` sequence for VRF route leaking. SSH apply verifies `known_hosts` and limits session time and prefix count.
- `cmd/repoquality` checks repository rules and enforces per-package coverage floors. CI checks for goroutine leaks with `goleak` and runs 11 Go fuzz targets. The v2.2.0 GA suite tests end-to-end recovery under injected faults.

### Changed

- The `github.com/ioplane/georoute` module separates `cmd/` entry points from feature packages under `internal/`. OCI images now ship under `ghcr.io/ioplane/georoute`.
- The CLI reads flag values directly from `GEOROUTE_*` variables. Explicit flags take precedence. GeoRoute ignores empty optional values but validates empty `GEOROUTE_CIRCUIT_BREAKER*` settings. If a setting requires a value, an empty value stops startup. An empty `GEOROUTE_CIRCUIT_BREAKER_MAX_CHURN_RATIO` disables the churn limit.
- The provider cache validates downloads before publishing blobs keyed by SHA-256 digest. `--cache-refresh-ttl` sets the refresh interval separately from `--cache-max-stale-age`. RPKI VRP cache entries have a fixed 15-minute refresh TTL. GeoRoute checks this TTL when it accesses the cache.
- `internal/sourcehttp` honors `Retry-After` and ties `If-None-Match` and HTTP `304` to the same verified cache generation. Only transient failures allow fallback to a verified snapshot within the age limit.
- `/live` reports process liveness. `/ready` requires the last cycle to have succeeded and the `last-success` marker to be fresh. Prometheus records cycle duration and stale cache use.
- CI runs on Blacksmith with Go and BuildKit caches. Both hosts enforce linear history. Release Please maintains the release PR (`skip-github-release: true`). `cmd/cimetadata` binds the Git tag and GitHub Release to the verified commit. GoReleaser builds and publishes Linux archives, `.deb` and `.rpm` packages, and `SHA256SUMS`.

### Performance

- The sweep-line verifier replaces quadratic scans with `O(I log I + P)` work for `I` input intervals and `P` output prefixes.
- Streaming ingestion and sharded merging kept peak RSS at 31.27 MiB or less in GA benchmarks. Peak cgroup v2 usage reached 43.51 MiB, below the 128 MiB budget with `--memory=256m`.

### Fixed

- Empty or malformed RIPE Stat responses and `/0` routes no longer replace cached or live data. Gzip reads enforce a 32 MiB decompression limit, check CRC32 and reject trailing data and symlinks (`O_NOFOLLOW`).
- Provider parsers reject malformed countries, ASNs, CIDRs and oversized records. IPinfo rejects incomplete ASN batches and invalid CSV booleans. RIR parsing detects IPv4 range overflow.
- ASN classification now detects conflicting provider types regardless of source order. IPIntel cannot claim local operator priority. RFC 9457 errors redact tokens and default missing `type` and `status` to `about:blank` and the HTTP status.
- Country instances share `.georoute-frr.lock` throughout each transaction. After `vtysh -C` and `nft -c -f -` pass, GeoRoute updates nftables before advertising BGP routes. Rollback uses live state differences and a separate timeout.
- `internal/fsio` aborts atomic replacement if it cannot preserve ownership or permissions. Downloads use private staging directories inside the cache.
- Startup rejects unexpected arguments, incompatible flags and invalid target and mode combinations. Conflicting `--mode` and `--target-mode` values or overlapping paths also stop startup. `--dry-run` skips lock, cache and `last-success` writes. `--run-timeout` applies to each refresh cycle.
- `cover.CanMerge` no longer treats identical prefixes as adjacent siblings.
- Signed feeds require a file path in `--target-output`. If publication fails before GeoRoute replaces both files, it tries to restore the previous feed and manifest. If rollback also fails, GeoRoute logs both errors in one message and exits with status 1. In daemon mode, GeoRoute stops the refresh loop before exiting. If only directory sync fails after both replacements, GeoRoute keeps the new pair and returns an error. GeoRoute reads the manifest, then the feed, verifies the signature and rereads the manifest. It rejects the pair if the manifest changes during verification or the feed does not match the manifest.
- IOS XE now cancels stalled SSH setup, synchronizes bounded output buffers and redacts secrets. `VerifyApplyOutput` checks exact managed state and rejects command echoes as proof. `VerifySaveOutput` requires explicit save confirmation. Smaller feeds remove obsolete prefix entries and static routes.
- HTTP startup or server errors stop the daemon. Failed cycles and `last-success` write errors clear readiness without failing the liveness probe.

### Security

- Builds use Go `1.27.5` (`golang:1.27.5-trixie`). CI uses `golangci-lint` `v2.16.0` and `govulncheck` `v1.11.0`.
- Dependencies now include `golang.org/x/crypto` `v0.62.0`, `golang.org/x/sys` `v0.51.0`, `github.com/AOzhogin/healthcheck` `v1.6.0` and `github.com/prometheus/client_golang` `v1.25.0`.
- Source downloads require TLS 1.3 by default. HTTP and profiling are off by default. The systemd daemon example binds HTTP to loopback. `--enable-pprof` requires a loopback listener.
- The systemd unit limits capabilities to `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_CHOWN`. `TimeoutStopSec=10min` leaves time for rollback.
- OCI images for `linux/amd64` and `linux/arm64` use `FROM scratch`. CI generates CycloneDX 1.6 and SPDX 2.3 SBOMs.

## [2.1.0] - 2026-06-27

### Added
- Daemon mode via `--refresh-interval` (`GEOROUTE_REFRESH_INTERVAL`) with graceful `SIGTERM` in-flight cycle draining.
- Operator-tunable flags `--http-timeout`, `--frr-reload-timeout`, `--nft-timeout`, `--retry-attempts`, `--retry-base-delay`, `--frr-reload-script`, and `--nft-binary`.
- Prometheus counter `georoute_skipped_overlap_total{country}` and per-cycle `run_id` correlation in structured logs.

### Changed
- Synchronously bind `--http-addr` via `healthServer.preBind()` before entering the work loop so port conflicts fail fast with exit code 1.

## [2.0.0] - 2026-06-27

### Added
- Multi-country `--country=<ISO2>` flag deriving FRR route-map, marker comments, nftables set names, cache paths, and lock files automatically.
- Operator prefix extensions (`--extras-v4-file`, `--extras-v6-file`), gzipped RIPE feed cache fallback (`--cache-file`, `--cache-max-age`), and `vtysh -C` pre-validation with automatic `frr.conf` rollback.
- Embedded health and Prometheus observability server (`--http-addr`, `/live`, `/ready`, `/metrics`) and structured `log/slog` logging (`--log-format=text|json`, `--log-level`).

## [1.0.0] - 2026-06-15

### Added
- Initial release: RIPE Stat country prefix fetch, minimal CIDR aggregation, atomic `frr.conf` marker splicing, atomic `nft -f -` `inet pbr` interval set updates, systemd units, and nftables/FRR deployment examples.

[2.1.0]: https://github.com/ioplane/georoute/releases/tag/v2.1.0
[2.0.0]: https://github.com/ioplane/georoute/releases/tag/v2.0.0
[1.0.0]: https://github.com/ioplane/georoute/releases/tag/v1.0.0
