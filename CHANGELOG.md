# Changelog

All notable changes to GeoRoute are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Migrate repository module and OCI publishing namespace to `github.com/ioplane/georoute` (`ghcr.io/ioplane/georoute`).
- Bounded TLS 1.3 IP intelligence source (`--source=ipintel`, `--ipintel-url`, `--ipintel-token-file`, `--ipintel-ca-file`, `--ipintel-blocklists`) with per-cycle `0600` token reload, memory zeroization, cursor-cycle detection, RFC 9457 problem redaction, and boundary-point difference oracle verification.
- GoBGP JSON feed renderer (`--target=gobgp-feed --mode=render`) with family filtering (`all|ipv4|ipv6`), protected-CIDR subtraction, minimal-cover verification, and reproducible `SOURCE_DATE_EPOCH` timestamps.
- Offline RFC 8785 canonical JSON + HKDF-SHA-256 / HMAC-SHA-256 manifest signing and verification (`--manifest-out`, `--manifest-key-file`, `--verify-manifest`, `--verify-feed`) and arbitrary-precision IPv4/IPv6 CIDR set diffing (`--diff-prev`, `--diff-next`, `--max-drop-ratio`).
- Incremental FRR BGP delta mode (`--frr-reload-mode=incremental`, `--vtysh-binary`, `--run-timeout`) with make-before-break prefix ordering, VRF header support, and compensating batch rollback.
- Optional `bgp.tools` ASN cross-check (`--bgptools-asns`, `--bgptools-user-agent`, `--bgptools-cache-dir`, `--bgptools-output`, `--bgptools-merge`) with strict JSONL/CSV limits and atomic cache staging.
- Cisco IOS XE candidate renderer and bounded SSH apply workflow (`--target=iosxe`, `--mode=render|apply`, static-origin, VRF-leak permit sequence, `known_hosts` verification, and state-aware postchecks).
- Native `GEOROUTE_*` environment variable binding for all CLI flags (ignoring empty optional variables in systemd `EnvironmentFile` units) and explicit `--enable-pprof` gate (disabled by default).
- Automated Release Please + GoReleaser v2 pipelines producing multi-arch `linux/amd64` and `linux/arm64` static binaries, `.deb`/`.rpm` packages, `SHA256SUMS`, CycloneDX 1.6 and SPDX 2.3 SBOMs, and `ghcr.io/ioplane/georoute` OCI images.
- Repository policy analyzer (`cmd/repoquality`), `go.uber.org/goleak` goroutine leak enforcement across all test suites, and Go fuzz targets for CIDR difference, extras parsing, and RFC 8785 manifests.

### Fixed
- Prevent empty or malformed RIPE Stat responses and `/0` default routes from overwriting the on-disk cache or wiping FRR and nftables prefix sets.
- Bound gzip cache decompression to 32 MiB, verify gzip CRC32 trailers, reject symlinks (`O_NOFOLLOW`), and allow cache fallback on transient HTTP `408` and `429` statuses.
- Serialize concurrent multi-country instances (`georoute@ru`, `georoute@uz`) sharing `/etc/frr/frr.conf` under `.georoute-frr.lock`, run `vtysh -C` staging syntax checks before mutating `nft`, preserve file permissions/ownership in `atomicWrite`, and detach live commit/rollback from premature signal cancellation.
- Reject invalid `--target` x `--mode` combinations (including `--target=file` with `apply`), skip lock/cache/`last-success` writes during `--dry-run`, apply `--run-timeout` per daemon refresh cycle, and fix `cover.CanMerge` on identical prefixes.
- Fix IOS XE SSH handshake cancellation on unresponsive endpoints, synchronize session output buffers, reject echoed `show` commands during postchecks, and redact secret lines in error excerpts.

### Security
- Upgrade toolchain to Go `1.27.5` (`golang:1.27.5-trixie`), `golangci-lint` `v2.16.0` maximum profile, `govulncheck` `v1.11.0`, `golang.org/x/crypto` `v0.62.0`, `golang.org/x/sys` `v0.51.0`, and `github.com/AOzhogin/healthcheck` `v1.6.0`.
- Disable `/debug/pprof/` by default behind `--enable-pprof` and drop unnecessary capabilities from `deploy/systemd/georoute@.service`.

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

[Unreleased]: https://github.com/ioplane/georoute/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/ioplane/georoute/releases/tag/v2.1.0
[2.0.0]: https://github.com/ioplane/georoute/releases/tag/v2.0.0
[1.0.0]: https://github.com/ioplane/georoute/releases/tag/v1.0.0
