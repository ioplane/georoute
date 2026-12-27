---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "architecture"
template: "../templates/architecture.md"
---

# Architecture overview

This document is for network engineers and for contributors who change the apply pipeline. It explains how `georoute` keeps Border Gateway Protocol (BGP) origination and Linux policy-based routing (PBR) consistent. After reading it, you can predict the state of both planes after each success or failure.

[Multi-source streaming](../architecture.md) produces the verified cover before the transaction starts.

## Problem statement

A country exit node needs two synchronized views of the same prefixes:

1. **Control plane (BGP):** the node must advertise country prefixes to peers. Remote nodes then steer matching traffic toward it.
2. **Data plane (Linux kernel):** the node must forward matching packets out its local uplink. It must not install 10,000 static routes into the main forwarding information base (FIB).

Static blackhole routes with `redistribute static` bloat the main FIB. They also couple peer advertisements to local forwarding. `georoute` separates the two planes and derives both from one exact minimal CIDR cover.

## Control-plane and data-plane topology

The SVG shows the cover input, the six transaction steps, the alternative targets, the kernel packet path and the package tiers. One run updates one target.

![Control plane and data plane of georoute](../../assets/architecture-control-data-plane.svg)

The Mermaid diagram shows one successful update for the country `UZ` with `--target=frr`. Set names follow the pattern `<cc>_v4` and `<cc>_v6`.

```mermaid
flowchart LR
    Feed["Prefix source: RIPE Stat, IP intelligence or multi-source sweep-line"] --> Agg["Minimal CIDR cover and /0 guard"]
    Agg --> Stage["Step 1: check with vtysh -C and nft -c -f -"]
    Stage --> Nft["Step 2: replace both sets atomically with nft -f - (inet pbr uz_v4, uz_v6)"]
    Nft --> BGP["Step 3: replace frr.conf atomically, then run frr-reload.py or vtysh -f"]
    Nft --> PBR["fwmark 0x201, ip rule, table 100, local uplink"]
    BGP --> Peers["BGP UPDATE (community 64496:201) to remote peers"]
```

## Transaction ordering and multi-country locking

Several country instances, for example `georoute@ru` and `georoute@uz`, can share `/etc/frr/frr.conf`. The diagram shows a live update with `--nft=true`.

```mermaid
sequenceDiagram
    participant G as georoute
    participant L as .georoute-frr.lock
    participant V as GeoRoute + vtysh -C
    participant N as nftables (inet pbr)
    participant F as FRR (frr.conf + bgpd)

    G->>L: Acquire shared exclusive flock (bounded wait)
    G->>F: Read current /etc/frr/frr.conf
    G->>V: Check both marker contexts and the complete candidate
    G->>F: Snapshot managed running networks by router, VRF and family
    G->>N: Snapshot both sets and check one batch with nft -c -f -
    G->>N: Apply the same bytes with nft -f - and verify both sets
    G->>F: Apply the selected mode and verify file and runtime
    G->>N: Verify both sets
    alt Apply or verification fails
        G->>N: Restore both sets in one batch and verify both snapshots
        G->>F: Restore the original file
        alt Verified sets cover all prefixes to restore
            G->>F: Reconcile running networks
        else Restore or verification failed
            G->>G: Block FRR reload and incremental commands
        end
        G->>F: Verify file bytes and exact network membership
        G->>N: Verify both interval sets
    end
    G->>L: Release shared flock
```

### Checks before a live change

1. GeoRoute reads a regular `frr.conf` under the lock with `O_NOFOLLOW` and keeps its bytes in memory. The file, the candidate and each command response have an 8 MiB limit.
2. Both marker pairs must be unique and inside the matching BGP unicast families.
3. The [syntax check](https://manpages.debian.org/testing/frr/vtysh.1.en.html) runs in all modes. It also runs for an unchanged file with `--nft=true`.
4. GeoRoute reads `show running-config` independently of the file. Reserve the country route-map for managed networks in each selected router and virtual routing and forwarding (VRF) instance.
5. The [nft JSON reader](https://manpages.debian.org/testing/libnftables1/libnftables-json.5.en.html) accepts plain addresses, prefixes and ranges in the two static interval sets. The limit is 100000 prefixes per family after range expansion.
6. GeoRoute compares address coverage for nftables and exact prefixes for BGP.
7. GeoRoute builds one batch for both sets and checks it with `nft -c -f -`. This check precedes any change to the file or to either live plane.

A failed check or snapshot stops the update before any live change.

### Apply

- GeoRoute passes the checked bytes to `nft -f -` and verifies both sets before it advertises routes.
- With `--nft=true`, GeoRoute requires `--reload=true` and `--frr-reload-mode=reload` or `incremental`.
- GeoRoute rejects an nft-only refresh if the file is unchanged but the running networks differ. Check this drift before you use `--force`.
- With `--nft=false`, GeoRoute skips all set operations.
- With `--nft=false` and `--reload=false` or `--frr-reload-mode=none`, GeoRoute stages only `frr.conf`. It then verifies that the running networks did not change. Success in this mode confirms only staging.

### Rollback

1. After a failure or cancellation, rollback gets [an independent context](https://pkg.go.dev/context#WithoutCancel) for 10 seconds. This budget includes verification.
2. If GeoRoute attempted an nftables update, it first restores both sets and checks them against their snapshots.
3. If either step fails, GeoRoute still attempts to restore the file. It skips both FRR reload and incremental commands.
4. With nftables enabled, GeoRoute checks the PBR coverage of all saved runtime prefixes. Before a reload, it also checks all managed file prefixes.
5. After a reload attempt, GeoRoute reloads the restored file only if these checks pass.
6. GeoRoute reads the running set again, adds `previous ∖ current` and withdraws `current ∖ previous`. A forced reannouncement of a prefix in both sets never becomes a withdrawal.

The default cycle lasts 5 minutes. The [service unit](../../../deploy/systemd/georoute@.service) limits start and stop to 10 minutes each. This leaves a reserve of 4 minutes and 50 seconds.

## Invariants and failure behavior

- The lock covers additions, withdrawals and all final checks.
- GeoRoute updates and verifies both nftables sets before it advertises new BGP routes.
- Snapshots exist only in memory. A process kill or an independent writer can prevent recovery.

| Failure | Final state | Signal |
|---|---|---|
| A marker, syntax, batch or snapshot check fails | File, sets and BGP networks stay unchanged | Exit code `1` |
| Apply fails and rollback passes all checks | Previous file, sets and networks are restored | `ErrRolledBack` with the original error |
| Restore or read-back fails | State is unconfirmed | `ErrRollbackFailed` with all causes, exit code `1` |

## FRR update modes

| Mode | Mechanism | When to use |
|---|---|---|
| `reload` (default) | Replaces `frr.conf` atomically and runs `frr-reload.py --reload` | Nodes where `frr.conf` describes the complete BGP state |
| `incremental` | Computes the exact set delta (`add` before `del`), applies it with `vtysh -f`, then commits `frr.conf` | Nodes where an external health prober changes live neighbor policy outside `frr.conf` |
| `none` or `--reload=false` | Requires `--nft=false`. Checks syntax and running networks with `vtysh` and writes only `frr.conf` | Staging before maintenance |

## Linux `output` chain and VRF behavior

A local packet already has a route decision when it enters the netfilter `output` hook. The chain type `type route hook output priority mangle` makes the kernel repeat the FIB lookup after `meta mark set` changes the mark.

On Linux VRF interfaces, an ingress packet traverses `prerouting` twice: first on the slave interface, then on the VRF master device. The rule `meta iifkind "vrf" return` at the start of the chain skips the second pass. The first pass keeps the O(log n) interval-set lookup.

## Package and component boundaries

[ADR-0003](../adr/0003-adopt-vertical-slice-package-architecture.md) splits the Go module into entrypoints under `cmd/` and acyclic tiers under `internal/`. `cmd/repoquality` enforces the four tiers.

```mermaid
flowchart TD
    Cmd["Tier 3: cmd/georoute, cmd/repoquality, cmd/cimetadata"] --> App["Tier 2: internal/app and internal/repoquality"]
    App --> Sources["Tier 1 sources: internal/ripe, ipintel, providers, bgptools, extras"]
    App --> Targets["Tier 1 targets: internal/frr, gobgp, iosxe"]
    App --> Telemetry["Tier 1 observability: internal/telemetry"]
    Sources --> Core["Tier 0 pure domain: internal/cover, manifest, provenance"]
    Sources --> Primitives["Tier 0 primitives: internal/fsio, sourcehttp"]
    Targets --> Core
    Targets --> Primitives
    Targets --> Telemetry
    Telemetry --> Primitives
```

- **Pure domain packages** (`internal/cover`, `internal/manifest`, `internal/provenance`) contain no HTTP, process or filesystem imports.
- **Source slices and target slices** never import each other. `internal/app` coordinates source ingestion and target dispatch.

## Verification

1. Check the source and the prefix counts without changing the node:

   ```bash
   sudo georoute --country=UZ --dry-run
   ```

   Expected result: exit code `0` and a summary line in the log. The example omits the `time` and `run_id` fields.

   ```text
   level=INFO msg="dry-run summary" country=uz nft_set_v4=uz_v4 v4_count=<N> nft_set_v6=uz_v6 v6_count=<N>
   ```

2. After a live update, compare the data plane with the control plane:

   ```bash
   sudo nft list set inet pbr uz_v4
   sudo vtysh -c 'show bgp ipv4 unicast route-map MARK-UZ-EXIT'
   ```

   Expected result: the nftables intervals cover every prefix that the BGP command lists.
