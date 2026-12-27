---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Glossary

This reference is for operators and contributors who read `georoute` code, configuration or runbooks. It defines the canonical terms and abbreviations. Use it to find the exact meaning of a term and to write it consistently.

## How the terms relate

The diagram follows the prefixes from the sources to both planes.

```mermaid
flowchart LR
    Sources["Sources"] --> Cover["CIDR minimal cover"]
    Cover --> Oracle["Difference oracle"]
    Oracle --> Breaker["Circuit breaker"]
    Breaker --> Control["Control plane: BGP routes"]
    Breaker --> Data["Data plane: nftables sets"]
    Breaker --> Feed["GoBGP feed"]
    Feed --> Manifest["JCS (RFC 8785) signed manifest"]
    Data --> Mark["fwmark"]
    Mark --> PBR["PBR: kernel routing table"]
```

## Terms

| Term | Definition |
|---|---|
| **CIDR minimal cover** | The unique sorted set of pairwise-disjoint, non-sibling CIDR prefixes covering an exact set of IP addresses. Computed by `cover.Aggregate`. |
| **Circuit breaker** | An optional check that blocks a target update when the new cover differs too much from the last committed cover. See the [circuit breaker contract](circuit-breaker.md). |
| **Control plane** | BGP route origination and peer advertisement managed via FRR (`bgpd`), GoBGP feeds, or Cisco IOS XE `route-map` policies. |
| **Data plane** | Packet classification and forwarding performed by Linux `nftables` interval sets (`inet pbr`), `fwmark`, and kernel policy routing (`ip rule`). |
| **Difference oracle** | Boundary-point verification in `verifyDifferenceOracle`. It checks `out == source \ blocklists` at `{first(p), last(p), first(p)-1, last(p)+1}` for every interval `p`. |
| **FRR marker block** | A comment pair with a two-space indent (`! BEGIN-<CC>-FEED-V{4,6}` / `! END-<CC>-FEED-V{4,6}`). It delimits `network` lines that `georoute` owns inside `frr.conf`. |
| **`fwmark`** | Linux skb packet mark set in `nftables` (`meta mark set 0x201`) and matched by `ip rule fwmark 0x201 lookup 100`. |
| **Helm OCI chart** | The Kubernetes package of `georoute`, published to an Open Container Initiative (OCI) registry as `oci://ghcr.io/ioplane/charts/georoute`. Available since `v2.3.0`. See the [Helm guide](helm.md). |
| **JCS (RFC 8785)** | JSON Canonicalization Scheme. It produces deterministic UTF-8 JSON byte sequences for cryptographic signing in `internal/manifest`. |
| **Keyless OIDC Cosign** | A Cosign signature that uses a short-lived GitHub Actions OpenID Connect (OIDC) identity instead of a persistent key. `cmd/cimetadata cosign-sign` creates it. Available since `v2.3.0`. |
| **Make-before-break** | Incremental update order. Covering and added `network` statements execute before `no network` withdrawals, and `nftables` updates precede BGP advertisements. |
| **PBR** | Policy-Based Routing. The kernel selects a routing table by packet attributes (`fwmark`), not only by the longest destination prefix match in the main FIB. |
| **SLSA Build Provenance** | A signed statement that links a release artifact to its source and build workflow, defined by Supply-chain Levels for Software Artifacts (SLSA). `actions/attest` creates it. Available since `v2.3.0`. See the [release process](releasing.md). |

## Examples

This dry run computes the minimal cover and shows the size of each `nftables` set:

```bash
sudo georoute --country=UZ --dry-run
```

The example omits the `time` and `run_id` fields:

```text
level=INFO msg="dry-run summary" country=uz nft_set_v4=uz_v4 v4_count=<N> nft_set_v6=uz_v6 v6_count=<N>
```

Verify the build provenance of a downloaded release archive:

```bash
gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
```

Expected result: exit code `0`.

## Related documents

- [Architecture](architecture.md)
- [Naming standard](standards/naming.md)
- [Configuration and CLI reference](configuration.md)
