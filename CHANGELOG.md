# Changelog

All notable changes to GeoRoute are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.4.0](https://github.com/ioplane/georoute/compare/v2.3.0...v2.4.0) (2026-12-28)


### Added

* **control-plane:** add cryptographic auth, RBAC, SoD, replay, idempotency, audit store, and generated protobuf stubs ([c52978f](https://github.com/ioplane/georoute/commit/c52978fe264800b21b1fa55a23ef2b79a6911f7f))
* **control-plane:** add gRPC TLS 1.3 and UDS control plane server, WatchEvents streaming, and cross-transport parity tests ([ddeb757](https://github.com/ioplane/georoute/commit/ddeb757b8b0bd9822731aa39c37900b510d2c33c))
* **control-plane:** add HTTP/REST control plane server, app Operations wiring, and OpenAPI/Protobuf parity gate ([149772f](https://github.com/ioplane/georoute/commit/149772f8dd45445a54d9b54fe71f0aeb55787b9b))
* **gobgp:** implement multi-policy feed schema v2 with JSON and NDJSON ([050ce15](https://github.com/ioplane/georoute/commit/050ce150bd466297612108f49c1821ebd0216001))
* **grctl,ci:** add watch, admin commands, GoReleaser packaging and 18-target dep gate ([088c56b](https://github.com/ioplane/georoute/commit/088c56bfbc2fb923508d12b4f98fb6cae747f0f5))
* **grctl:** add operator CLI MVP and control-plane client ([0a4b837](https://github.com/ioplane/georoute/commit/0a4b83794a63ae2243af6d40820012aab8c98d3e))
* **iosxe:** add transactional SSH apply with revert timer ([667452e](https://github.com/ioplane/georoute/commit/667452e7586480480f1b621d693a93aa2e1a9baf))
* **iosxe:** support dual-stack IPv4 and IPv6 candidate generation ([e2e4d83](https://github.com/ioplane/georoute/commit/e2e4d83c36b192b06a2124a8a8159d4cde143ee2))
* **ocserv:** implement render-only split-tunnel target slice ([f39d7f1](https://github.com/ioplane/georoute/commit/f39d7f1da12cc5b829692b6e22b59162736248d5))
* **provenance,manifest,app:** add blocked cover partition and 4-domain manifest auth ([8cb356d](https://github.com/ioplane/georoute/commit/8cb356dcee37fc756bd59e5d7c3da327034da8fc))
* **telemetry:** add OpenMetrics 1.0, trace exemplars, and slog correlation ([d2d07c1](https://github.com/ioplane/georoute/commit/d2d07c1a419df760e172ade1d957e4d2ac6d8416))
* **telemetry:** add OTLP/gRPC and OTLP/HTTP exporters with cgroup v2 qualification ([9fd2c03](https://github.com/ioplane/georoute/commit/9fd2c03fd047c35db4bb2238563650be2d563526))


### Changed

* **iosxe,app:** split state model, renderer, and SSH dialogue lifecycle ([ccd6849](https://github.com/ioplane/georoute/commit/ccd6849ea6117242c132ffadd4b6e92cd9b4d472))


### Documentation

* **api:** add ADR-0007, OpenAPI 3.2.1, and Protobuf control plane contract ([e7b5c44](https://github.com/ioplane/georoute/commit/e7b5c444de2174362a47de87126e9aa1534dacfa))
* **gobgp:** add ADR-0004 and GoBGP feed Schema v2 contract ([1f1c5da](https://github.com/ioplane/georoute/commit/1f1c5da9f0aceb6798a26da17e0bf104659b75e9))
* **grctl:** add ADR-0006 and operator CLI contract ([a5fe3ca](https://github.com/ioplane/georoute/commit/a5fe3ca4c210091398ca9f1fc73ef76814ab24df))
* **ocserv:** add ADR-0005 and split-tunnel export contract ([11f2882](https://github.com/ioplane/georoute/commit/11f28826dde135ba219010ce3b94db88c9783091))
* standardize documentation with templates, code examples, Mermaid, and SVG ([0d66cb8](https://github.com/ioplane/georoute/commit/0d66cb80ed1b06847156eeee7d64490c5c495ace))
* sync README, index, ADR registry, manpage and specs with main ([934f20f](https://github.com/ioplane/georoute/commit/934f20f282f03c48130034e72d56eebb099f48e7))

## [2.3.0](https://github.com/ioplane/georoute/compare/v2.2.1...v2.3.0) (2026-12-27)

### Added

- GoReleaser builds `.tar.gz` archives for `linux`, `freebsd`, `openbsd` and `darwin` on `amd64` and `arm64`. It uses `nfpms` to build Linux packages in `.deb`, `.rpm`, `.apk` and `.pkg.tar.zst` formats. The pure-Go command `cmd/cimetadata build-freebsd-pkg` builds FreeBSD `.pkg` packages for `pkg(8)` on both architectures. `cmd/cimetadata build-manpage` creates the compressed manual page `georoute.1.gz` for every archive and package. ([617b6c6](https://github.com/ioplane/georoute/commit/617b6c6fcade4854ed5e2eac8d59a8d982f76dec))
- The Helm chart in `deploy/helm/georoute/` supports `Deployment` and `CronJob` (`backoffLimit: 0`). By default, containers run as a non-root user (`65532:65532`) with a read-only root filesystem. The chart validates values against a JSON Schema and supports `ServiceMonitor`, `NetworkPolicy` and `PodDisruptionBudget`. CI uses `cmd/cimetadata helm-check` and `helm-publish` to validate the chart and publish it to `oci://ghcr.io/ioplane/charts/georoute` and GitHub Releases. Any failure stops the release. ([90f1518](https://github.com/ioplane/georoute/commit/90f1518c2424d75b0e26969c9540d42220857ca7))
- The CI job `Race Tests & Static Build (arm64)` runs on the native Blacksmith ARM64 runner `blacksmith-4vcpu-ubuntu-2404-arm`. It runs `go mod verify`, `go vet` and `go test -race -shuffle=on`, enforces minimum test coverage for each package and builds a static `linux/arm64` binary. Both `.github/actionlint.yaml` and `internal/repoquality` allow this runner. ([210358d](https://github.com/ioplane/georoute/commit/210358df9c00d465685d8ab099033189224740c6))

### Security

- `actions/attest` `v4.2.2` creates SLSA Build Provenance attestations for the files in `SHA256SUMS`, multi-architecture OCI images, Helm OCI charts and chart archives. `cmd/cimetadata cosign-sign` uses Sigstore Cosign `v3.1.7` and OIDC for keyless signing of `SHA256SUMS`, Helm chart checksum files (`.tgz.sha256`), OCI images and OCI charts. Tag recovery runs require the tag commit to match `WORKFLOW_SHA`. ([b1c3c3c](https://github.com/ioplane/georoute/commit/b1c3c3c7dcef5e83a2648be6f677723f9de9d7b0))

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
