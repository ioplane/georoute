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

`georoute` synchronizes the BGP control plane and the Linux `nftables` data plane for country-split exit nodes without polluting the kernel's main FIB. From a single RIPE Stat or TLS 1.3 IP intelligence feed — or by fusing all 5 RIR registries, IPinfo, IPLocate, DB-IP, IP2Location/IP2Proxy, RFC 8805 Geofeeds, MRT BGP RIBs, and RPKI VRPs through an exact 128-bit sweep-line engine — it computes the minimal CIDR cover and applies updates fail-closed across local FRR + `nftables`, GoBGP JSON injectors, plain CIDR files, or Cisco IOS XE routers.

## Key capabilities

- **Autonomous multi-source provenance engine:** merges open feeds (5 RIR delegated registries, RFC 8805 geofeeds, DB-IP Lite, IPLocate CC BY 4.0, RouteViews/RIPE RIS MRT RIBs via BGPKIT Broker, `bgp.tools`, RFC 6811 RPKI VRPs) and API-key providers (IPinfo Lite/Core/Plus downloads + `/AS{asn}` & `/batch` REST API, IPLocate daily downloads, IP2Location/IP2Proxy Lite) with exact 128-bit sweep-line ranking and provider-type policy splitting (`201` ISP, `202` cloud/hosting, `203` CDN, `block` VPN/proxy).
- **Decoupled control and data planes:** advertises country CIDRs in FRR BGP (`network <cidr> route-map MARK-<CC>-EXIT`) while steering packets in O(log n) through `nftables` interval sets (`inet pbr <cc>_v4`, `<cc>_v6`) and `fwmark` policy routing.
- **Make-before-break safety:** pre-validates FRR candidates (`vtysh -C`) before touching `nftables`, updates `nft -f -` atomically before BGP origination, serializes multi-country instances (`georoute@ru`, `georoute@uz`) via `.georoute-frr.lock`, and supports incremental `vtysh -f` delta batches.
- **Fail-closed feed pipeline:** rejects empty feeds, `/0` default routes, unmasked CIDRs, symlinks (`O_NOFOLLOW`), and oversized streams; falls back to a CRC-verified gzipped cache on transient upstream failures (`5xx`, `408`, `429`).
- **Authenticated multi-target rendering:** emits deterministic GoBGP JSON feeds with RFC 8785 JCS + HKDF-SHA-256 manifests, arbitrary-precision CIDR set diffs (`--max-drop-ratio`), and Cisco IOS XE prefix-list/route-map candidates with `known_hosts`-verified SSH apply.
- **Observability:** HTTP is off by default. Use `--refresh-interval=12h --http-addr=127.0.0.1:9090` for
  `/live`, `/ready`, and Prometheus `/metrics`. Each cycle has a `run_id` in JSON logs.
  Only daemon mode supports HTTP. The optional `--enable-pprof` flag requires a loopback address.

## Architecture overview

```mermaid
flowchart TD
    Source["Prefix Source (RIPE Stat HTTPS or TLS 1.3 IP Intelligence)"] --> Validate["Strict Parse, /0 Guard, Extras & Blocklist Subtraction"]
    Validate --> Cover["Exact Minimal CIDR Cover (IPv4 + IPv6)"]
    Cover --> Target{"--target"}
    Target -->|"frr (default)"| Stage["vtysh -C Syntax Precheck (.georoute-frr.lock)"]
    Stage --> Nft["Atomic nft -f - Set Replace (inet pbr <cc>_v4 / <cc>_v6)"]
    Nft --> FRR["Atomic frr.conf Splice + frr-reload.py or Incremental vtysh"]
    Target -->|"gobgp-feed"| GoBGP["Deterministic JSON Feed + RFC 8785 HMAC Manifest"]
    Target -->|"iosxe"| IOSXE["Cisco IOS XE Candidate Render or Verified SSH Apply"]
    Target -->|"file"| FileOut["Canonical Line-Delimited Prefix Artifact"]
```

## Installation

### Release archives, packages and OCI images

[Download release assets](https://github.com/ioplane/georoute/releases/latest)

| OS | Architectures | Downloads |
|---|---|---|
| Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` for `pkg(8)` |
| OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |

Every archive and package includes `georoute.1.gz`. GitHub Releases also provides
`SHA256SUMS` and two SBOMs per archive, one in CycloneDX format and one in SPDX format.

Pull the multi-arch OCI image for `linux/amd64` and `linux/arm64`.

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

All formatting, static analysis (`golangci-lint` v2.16.0 maximum profile), repository policy (`cmd/repoquality`), vulnerability scanning (`govulncheck`), and race/goroutine-leak tests run reproducibly in Podman or Docker:

```bash
make podman-ci
```

## Documentation

| Guide | English | Русский |
|---|---|---|
| Documentation index | [docs/en/index.md](docs/en/index.md) | [docs/ru/index.md](docs/ru/index.md) |
| Architecture & update ordering | [docs/en/architecture/overview.md](docs/en/architecture/overview.md) | [docs/ru/architecture/overview.md](docs/ru/architecture/overview.md) |
| Multi-source provenance & API providers | [docs/en/data-sources.md](docs/en/data-sources.md) | [docs/ru/data-sources.md](docs/ru/data-sources.md) |
| Configuration & CLI reference | [docs/en/configuration.md](docs/en/configuration.md) | [docs/ru/configuration.md](docs/ru/configuration.md) |
| Node deployment guide | [docs/en/deployment.md](docs/en/deployment.md) | [docs/ru/deployment.md](docs/ru/deployment.md) |
| Kubernetes deployment with Helm | [docs/en/helm.md](docs/en/helm.md) | [docs/ru/helm.md](docs/ru/helm.md) |
| Day-2 operational runbook | [docs/en/runbooks/operations.md](docs/en/runbooks/operations.md) | [docs/ru/runbooks/operations.md](docs/ru/runbooks/operations.md) |
| IP intelligence TLS 1.3 client | [docs/en/ipintel-client.md](docs/en/ipintel-client.md) | [docs/ru/ipintel-client.md](docs/ru/ipintel-client.md) |
| Signed manifests & CIDR diffing | [docs/en/manifest-and-diff.md](docs/en/manifest-and-diff.md) | [docs/ru/manifest-and-diff.md](docs/ru/manifest-and-diff.md) |
| Security threat model | [docs/en/security/threat-model.md](docs/en/security/threat-model.md) | [docs/ru/security/threat-model.md](docs/ru/security/threat-model.md) |
| Naming & Go style standards | [docs/en/standards/naming.md](docs/en/standards/naming.md) | [docs/ru/standards/naming.md](docs/ru/standards/naming.md) |
| Architecture decision records | [docs/en/adr/](docs/en/adr/) | [docs/ru/adr/](docs/ru/adr/) |

## License

Released under the [MIT License](LICENSE).
