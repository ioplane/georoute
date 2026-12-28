<div align="center">
  <img src="docs/assets/logo.png" alt="GeoRoute mascot logo" width="220" />
  <h1>GeoRoute</h1>
  <p><strong>Country-based BGP route origination, nftables policy-routing controller, and verified prefix feed renderer in Go</strong></p>
  <p><em>GeoRoute is part of <strong>ioplane</strong>.</em></p>
  <p>
    <a href="https://github.com/ioplane/georoute/actions/workflows/ci.yml"><img src="https://github.com/ioplane/georoute/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/ioplane/georoute/actions/workflows/codeql.yml"><img src="https://github.com/ioplane/georoute/actions/workflows/codeql.yml/badge.svg" alt="CodeQL" /></a>
    <a href="https://github.com/ioplane/georoute/releases/latest"><img src="https://img.shields.io/github/v/release/ioplane/georoute" alt="Latest Release" /></a>
    <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?logo=go" alt="Go 1.27.5" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
  </p>
  <p>
    <a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <a href="docs/en/index.md">Documentation</a> · <a href="CHANGELOG.md">Changelog</a>
  </p>
</div>

---

`georoute` is for operators of country-split exit nodes. It synchronizes the BGP control plane and the Linux `nftables` data plane without polluting the kernel's main FIB.

GeoRoute reads one RIPE Stat or TLS 1.3 IP intelligence feed, or merges several sources. It computes the minimal CIDR cover and applies updates fail-closed to one target. The targets are local FRR + `nftables`, a GoBGP feed, an `ocserv` split-tunnel profile, a Cisco IOS XE router and a plain CIDR file.

An optional control plane API and the separate command-line interface (CLI) `grctl` give operators authenticated access to the daemon.

## Key capabilities

- **Multi-source provenance engine:** ranks sources with an exact 128-bit sweep line and splits policies by provider type (`201` ISP, `202` cloud/hosting, `203` CDN, `block` VPN/proxy).
  - Open feeds: 5 RIR delegated registries, RFC 8805 geofeeds, DB-IP Lite, IPLocate CC BY 4.0, RouteViews/RIPE RIS MRT RIBs via BGPKIT Broker, `bgp.tools` and RFC 6811 RPKI VRPs.
  - API-key providers: IPinfo Lite/Core/Plus downloads and the `/AS{asn}` and `/batch` REST API, IPLocate daily downloads, IP2Location/IP2Proxy Lite.
- **Separate control and data planes:** advertises country CIDRs in FRR BGP (`network <cidr> route-map MARK-<CC>-EXIT`). It steers packets in O(log n) through `nftables` interval sets (`inet pbr <cc>_v4`, `<cc>_v6`) and `fwmark` policy routing.
- **Make-before-break safety:** checks the FRR candidate (`vtysh -C`) before it touches `nftables`, and updates `nft -f -` atomically before BGP origination. The `.georoute-frr.lock` file serializes country instances (`georoute@ru`, `georoute@uz`). GeoRoute also supports incremental `vtysh -f` delta batches.
- **Fail-closed feed pipeline:** rejects empty feeds, `/0` default routes, unmasked CIDRs, symlinks (`O_NOFOLLOW`) and oversized streams. On transient upstream failures (`5xx`, `408`, `429`), it uses a CRC-verified gzipped cache.
- **Five targets:** `--target` selects one output for each run.
  - `frr` updates local FRR BGP and `nftables`.
  - `gobgp-feed` renders a Schema v1 JSON feed, or a Schema v2 feed with policy groups in JSON or NDJSON.
  - `ocserv` renders a split-tunnel route profile for one access group.
  - `iosxe` renders Cisco IOS XE prefix-list and route-map candidates and applies them over SSH with `known_hosts` verification.
  - `file` renders a plain CIDR list.
- **Circuit breaker:** the optional `--circuit-breaker` flag protects all five targets. It blocks an update if the new cover differs too much from the last committed cover.
- **Signed artifacts:** GeoRoute can sign GoBGP feeds and `ocserv` profiles with RFC 8785 JCS + HKDF-SHA-256 manifests. It also calculates arbitrary-precision CIDR set diffs (`--max-drop-ratio`).
- **Control plane API:** gives remote access to the daemon through one Protobuf contract and its OpenAPI 3.2.1 document. All listeners are off by default.
  - Transports: gRPC over TLS 1.3, HTTPS REST over TLS 1.3 and gRPC over a local Unix domain socket (UDS). The UDS listener checks peer credentials and requires Linux or macOS. Only gRPC streams events.
  - Authentication: operators sign each request with an OpenSSH Ed25519 key. Automation uses HKDF-HMAC-SHA-256.
  - Authorization: role-based access control (RBAC) defines five roles. Separation of duties (SoD) requires a second principal to approve a circuit breaker override or a new key.
  - Request safety: the server rejects a reused nonce. The scope of mutation idempotency is `(principal, audience, operation, idempotency_key)`. The server keeps a completed record for at least 24 hours and returns the stored response to an identical retry. An append-only audit log records mutations and denials.
- **Operator CLI `grctl`:** a separate binary that calls the control plane API over gRPC, HTTPS or UDS. It also verifies manifests and compares CIDR lists offline.
- **Observability:** the HTTP server is off by default and requires daemon mode. Use `--refresh-interval=12h --http-addr=127.0.0.1:9090` to enable it. The optional `--enable-pprof` flag requires a loopback address.
  - Probes: `/live` and `/ready`.
  - Metrics: `/metrics` serves Prometheus text or OpenMetrics 1.0. OpenMetrics exemplars contain `trace_id` and `span_id`.
  - Logs: JSON and text records contain a `run_id` for each cycle. GeoRoute redacts secrets.
  - OpenTelemetry Protocol (OTLP): the optional `--otlp-endpoint` flag enables export of traces, metrics and logs over OTLP/gRPC or OTLP/HTTP. Export covers one-shot and periodic routing cycles. Offline manifest verification, CIDR diff and administrator key recovery exit before OTLP starts. The queues are bounded. Export is fail-open: a collector failure does not change the routing result.

## Architecture overview

One verified prefix cover feeds one target per run: `frr` (default), `gobgp-feed`, `ocserv`, `iosxe` or `file`. For the `frr` target, GeoRoute updates `nftables` before BGP. In daemon mode, `grctl` can start a run through the control plane API.

![Control-plane and data-plane architecture of georoute](docs/assets/architecture-control-data-plane.svg)

```mermaid
flowchart LR
    Grctl["grctl or automation"] -->|"gRPC, HTTPS or UDS"| Api["Control plane API"]
    Api -->|"Starts a run"| Cycle
    subgraph Cycle["GeoRoute cycle"]
        Sources["Prefix sources"] --> Cover["Verified minimal cover"]
        Cover --> Breaker["Optional circuit breaker"]
        Breaker --> Target{"Which target?"}
    end
    Target -->|"frr"| Nft["nftables sets"]
    Nft --> Bgp["FRR BGP"]
    Target -->|"gobgp-feed"| Feed["GoBGP feed, Schema v1 or v2"]
    Target -->|"ocserv"| Profile["ocserv split-tunnel profile"]
    Target -->|"iosxe"| Router["Cisco IOS XE"]
    Target -->|"file"| File["CIDR file"]
    Cycle -.-> Signals["Probes, metrics, logs and optional OTLP"]
```

The [architecture overview](docs/en/architecture/overview.md) describes the update order. The [control plane API reference](docs/en/specs/control-plane-api.md) describes the trust boundaries.

## Installation

### Release archives, packages and OCI images

[Download release assets](https://github.com/ioplane/georoute/releases/latest)

| Program | OS | Architectures | Downloads |
|---|---|---|---|
| `georoute` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `georoute` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` for `pkg(8)` |
| `georoute` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `georoute` | Linux containers and Kubernetes | `amd64`, `arm64` | OCI image, [Helm chart](docs/en/helm.md) |
| `grctl` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `grctl` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` for `pkg(8)` |
| `grctl` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `grctl` | Windows (`windows`) | `amd64`, `arm64` | `.zip` |

Releases after `v2.3.0` include `grctl`. Each archive and package includes the manual page of its program, `georoute.1.gz` or `grctl.1.gz`.
GitHub Releases also provides `SHA256SUMS` and two software bills of materials (SBOMs) per archive, one in CycloneDX format and one in SPDX format.
The Cosign signature of `SHA256SUMS` and the SLSA Build Provenance attestations cover the files of both programs.

Pull the multi-arch `georoute` OCI image for `linux/amd64` and `linux/arm64`.

```bash
docker pull ghcr.io/ioplane/georoute:latest
```

### Verify a release before installation

Download `SHA256SUMS`, `SHA256SUMS.sigstore.json` and all listed files for your version.
The example uses `v2.3.0`. Verify the keyless Cosign signature with GitHub Actions OIDC,
then the checksums and the SLSA Build Provenance attestation for your archive. Stop if any check fails.

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
```

For an OCI image, verify the digest before deployment.

```bash
gh attestation verify oci://ghcr.io/ioplane/georoute:v2.3.0 --repo ioplane/georoute
cosign verify ghcr.io/ioplane/georoute:v2.3.0 \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$'
```

See [package and SBOM verification](docs/en/releasing.md) and [Helm chart verification](docs/en/helm.md).

### FreeBSD and OpenBSD

On FreeBSD and OpenBSD, use `--target=file` or `--target=gobgp-feed` with `--mode=render`,
`--target=iosxe` with render or apply, or `--target=frr --nft=false` with local FRR.
Set `--frr-conf`, `--vtysh-binary` and `--frr-reload-script` to the installed paths as needed.
Offline checks support `--verify-manifest` with `--verify-feed` and `--diff-prev` with `--diff-next`.
Only Linux supports nftables (`--nft=true`) and the supplied systemd units.

On FreeBSD, verify the checksum, replace `<ver>` with the version without `v` and choose
`amd64` or `arm64`. Run the installation as root.

```text
pkg add georoute_<ver>_freebsd_amd64.pkg
man georoute
```

See the [release guide](docs/en/releasing.md) for `daemon(8)` and `cron(8)` examples.

### Build from source

```bash
make build
sudo make install
sudo make install-systemd INSTANCE=ru
```

## Quick start

1. **Dry-run a country feed** (fetches, validates, aggregates, and logs a sample with zero disk writes):

   ```bash
   georoute --country=UZ --dry-run
   ```

2. **Enable periodic systemd sync** (`/etc/georoute/ru.env` requires only `GEOROUTE_COUNTRY=RU`):

   ```bash
   sudo install -d -m 0750 /etc/georoute
   sudo cp deploy/systemd/georoute.env.example /etc/georoute/ru.env
   sudo systemctl enable --now georoute@ru.timer
   ```

3. **Render and sign a GoBGP injector feed** with protected-prefix subtraction:

   ```bash
   georoute \
     --country=UZ \
     --target=gobgp-feed \
     --mode=render \
     --gobgp-community=64496:201,64496:202 \
     --gobgp-local-pref=200 \
     --gobgp-next-hop=192.0.2.1 \
     --gobgp-exclude-file=/etc/georoute/protected.txt \
     --target-output=/var/lib/georoute/uz-feed.json \
     --manifest-out=/var/lib/georoute/uz-feed.manifest \
     --manifest-key-file=/etc/georoute/manifest.key
   ```

4. **Verify a signed feed and enforce a maximum address-drop ratio** before rollout:

   ```bash
   georoute --verify-manifest=/var/lib/georoute/uz-feed.manifest --verify-feed=/var/lib/georoute/uz-feed.json --manifest-key-file=/etc/georoute/manifest.key
   georoute --diff-prev=prev-v4.txt --diff-next=next-v4.txt --max-drop-ratio=1/10
   ```

5. **Render a Cisco IOS XE candidate** using RFC 5737 / RFC 5398 parameters:

   ```bash
   georoute \
     --country=RU \
     --target=iosxe \
     --mode=render \
     --iosxe-replace-prefix-list \
     --iosxe-route-map=RM-RU-GEOROUTE-OUT \
     --iosxe-route-map-seq=20 \
     --iosxe-static-next-hop=192.0.2.1 \
     --iosxe-bgp-as=65536 \
     --target-output=iosxe-ru.cfg
   ```

## Containerized verification

One command runs all checks in Podman or Docker: formatting, static analysis (`golangci-lint` v2.16.0 maximum profile), repository policy (`cmd/repoquality`), vulnerability scanning (`govulncheck`), and race and goroutine-leak tests.

```bash
make podman-ci
```

## Documentation

| Guide | English | Русский |
|---|---|---|
| Documentation index | [docs/en/index.md](docs/en/index.md) | [docs/ru/index.md](docs/ru/index.md) |
| Architecture and update order | [docs/en/architecture/overview.md](docs/en/architecture/overview.md) | [docs/ru/architecture/overview.md](docs/ru/architecture/overview.md) |
| Streaming multi-source merge | [docs/en/architecture.md](docs/en/architecture.md) | [docs/ru/architecture.md](docs/ru/architecture.md) |
| Security threat model | [docs/en/security/threat-model.md](docs/en/security/threat-model.md) | [docs/ru/security/threat-model.md](docs/ru/security/threat-model.md) |
| Node deployment guide | [docs/en/deployment.md](docs/en/deployment.md) | [docs/ru/deployment.md](docs/ru/deployment.md) |
| Kubernetes deployment with Helm | [docs/en/helm.md](docs/en/helm.md) | [docs/ru/helm.md](docs/ru/helm.md) |
| Operations runbook | [docs/en/runbooks/operations.md](docs/en/runbooks/operations.md) | [docs/ru/runbooks/operations.md](docs/ru/runbooks/operations.md) |
| Signed manifests and CIDR diffs | [docs/en/manifest-and-diff.md](docs/en/manifest-and-diff.md) | [docs/ru/manifest-and-diff.md](docs/ru/manifest-and-diff.md) |
| Benchmarks | [docs/en/benchmarks.md](docs/en/benchmarks.md) | [docs/ru/benchmarks.md](docs/ru/benchmarks.md) |
| Mirroring and releases | [docs/en/releasing.md](docs/en/releasing.md) | [docs/ru/releasing.md](docs/ru/releasing.md) |
| Configuration and CLI reference | [docs/en/configuration.md](docs/en/configuration.md) | [docs/ru/configuration.md](docs/ru/configuration.md) |
| Observability reference | [docs/en/observability.md](docs/en/observability.md) | [docs/ru/observability.md](docs/ru/observability.md) |
| Data sources and API providers | [docs/en/data-sources.md](docs/en/data-sources.md) | [docs/ru/data-sources.md](docs/ru/data-sources.md) |
| IP intelligence TLS 1.3 client | [docs/en/ipintel-client.md](docs/en/ipintel-client.md) | [docs/ru/ipintel-client.md](docs/ru/ipintel-client.md) |
| Circuit breaker contract | [docs/en/circuit-breaker.md](docs/en/circuit-breaker.md) | [docs/ru/circuit-breaker.md](docs/ru/circuit-breaker.md) |
| GoBGP feed Schema v2 reference | [docs/en/specs/gobgp-feed-schema-v2.md](docs/en/specs/gobgp-feed-schema-v2.md) | [docs/ru/specs/gobgp-feed-schema-v2.md](docs/ru/specs/gobgp-feed-schema-v2.md) |
| ocserv split-tunnel profile reference | [docs/en/specs/ocserv-split-tunnel.md](docs/en/specs/ocserv-split-tunnel.md) | [docs/ru/specs/ocserv-split-tunnel.md](docs/ru/specs/ocserv-split-tunnel.md) |
| grctl CLI reference | [docs/en/specs/grctl-cli.md](docs/en/specs/grctl-cli.md) | [docs/ru/specs/grctl-cli.md](docs/ru/specs/grctl-cli.md) |
| Control plane API reference | [docs/en/specs/control-plane-api.md](docs/en/specs/control-plane-api.md) | [docs/ru/specs/control-plane-api.md](docs/ru/specs/control-plane-api.md) |
| Glossary | [docs/en/glossary.md](docs/en/glossary.md) | [docs/ru/glossary.md](docs/ru/glossary.md) |
| Documentation standard | [docs/en/standards/documentation.md](docs/en/standards/documentation.md) | [docs/ru/standards/documentation.md](docs/ru/standards/documentation.md) |
| Document templates | [docs/en/templates/README.md](docs/en/templates/README.md) | [docs/ru/templates/README.md](docs/ru/templates/README.md) |
| Naming standard | [docs/en/standards/naming.md](docs/en/standards/naming.md) | [docs/ru/standards/naming.md](docs/ru/standards/naming.md) |
| Go coding style | [docs/en/standards/coding-style.md](docs/en/standards/coding-style.md) | [docs/ru/standards/coding-style.md](docs/ru/standards/coding-style.md) |
| Architecture decision records | [docs/en/adr/README.md](docs/en/adr/README.md) | [docs/ru/adr/README.md](docs/ru/adr/README.md) |
| RFC proposals | [docs/en/rfc/README.md](docs/en/rfc/README.md) | [docs/ru/rfc/README.md](docs/ru/rfc/README.md) |

## License

Released under the [MIT License](LICENSE).
