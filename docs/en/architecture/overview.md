---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Architecture overview

This document explains how `georoute` keeps BGP route origination and Linux policy-based routing consistent from one country prefix snapshot. Target readers are network engineers and contributors modifying the apply pipeline.

[Multi-source streaming](../architecture.md) produces the verified cover before the transaction starts.

## Problem statement

Country-split exit nodes require two synchronized prefix views:

1. **Control plane (BGP):** the exit node must advertise country prefixes to peers so remote nodes steer matching traffic toward it.
2. **Data plane (Linux kernel):** the exit node must forward matching packets out its local uplink without installing 10,000 static routes into the main FIB.

Installing static blackhole routes and running `redistribute static` bloats the main FIB and couples peer advertisements to local forwarding. `georoute` keeps the two planes separate while deriving both from the same exact minimal CIDR cover.

## Control-plane and data-plane topology

```mermaid
flowchart LR
    Feed["Prefix Source (RIPE Stat, IP Intelligence, or Multi-Source Sweep-Line)"] --> Agg["Minimal CIDR Cover + /0 Guard"]
    Agg --> Stage["1. Validate with vtysh -C and nft -c -f -"]
    Stage --> Nft["2. nft -f - Atomic Set Replace (inet pbr <cc>_v4 / <cc>_v6)"]
    Nft --> BGP["3. Atomic frr.conf Splice + frr-reload.py or vtysh -f"]
    Nft --> PBR["fwmark 0x201 -> ip rule -> table 100 -> Local Uplink"]
    BGP --> Peers["BGP UPDATE (Community 64512:201) -> Remote Peers"]
```

## Transaction ordering and multi-country locking

Multiple country instances (`georoute@ru`, `georoute@uz`) can share `/etc/frr/frr.conf`. The diagram shows a live update with `--nft=true`.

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

1. Under the lock, GeoRoute reads a regular `frr.conf` with `O_NOFOLLOW` and keeps its bytes in memory. The file, candidate and each command response have an 8 MiB limit. Both marker pairs must be unique and inside the matching BGP unicast families. The [syntax check](https://manpages.debian.org/testing/frr/vtysh.1.en.html) runs in all modes, including an unchanged file with `--nft=true`. A failed check or snapshot stops the update before any live change.
2. GeoRoute reads `show running-config` independently of the file. Reserve the country route-map for managed networks in each selected router and VRF. The [nft JSON reader](https://manpages.debian.org/testing/libnftables1/libnftables-json.5.en.html) accepts plain addresses, prefixes and ranges in the two static interval sets, up to 100000 prefixes per family after range expansion. It compares address coverage. BGP comparison uses exact prefixes.
3. With `--nft=true`, GeoRoute requires `--reload=true` and `--frr-reload-mode=reload` or `incremental`. It rejects an nft-only refresh if the file is unchanged but the running networks differ. Check this drift before using `--force`.
4. GeoRoute builds one batch for both sets. It checks the batch with `nft -c -f -` before changing the file or either live plane. It passes the same bytes to `nft -f -` and verifies both sets before advertising routes.
5. With `--nft=false`, GeoRoute skips all set operations. If `--reload=false` or `--frr-reload-mode=none`, it stages only `frr.conf` and verifies that running networks stayed unchanged. Success in this mode confirms only staging.
6. After failure or cancellation, rollback gets [an independent context](https://pkg.go.dev/context#WithoutCancel) for 10 seconds, including verification. With the default 5-minute cycle, this leaves 4 minutes and 50 seconds for both start and stop under the 10-minute limits in the [service unit](../../../deploy/systemd/georoute@.service).
7. If GeoRoute attempted an nftables update, it first restores both sets and checks them against their snapshots. If either step fails, GeoRoute still attempts to restore the file. It skips both FRR reload and incremental commands.
8. During rollback with nftables enabled, GeoRoute checks PBR coverage of all saved runtime prefixes and, before reload, all managed file prefixes. After a reload attempt, GeoRoute reloads the restored file only if the checks pass. It reads the actual running set again, adds `previous ∖ current` and withdraws `current ∖ previous`. A forced reannouncement in both sets never becomes a withdrawal.
9. The lock covers additions, withdrawals and all final checks. Only a verified restoration returns `ErrRolledBack` alongside the original error. A failed restore or read-back returns `ErrRollbackFailed` with all causes and stops the process with exit code 1. Snapshots are volatile. A process kill or an independent writer can prevent recovery.

## Incremental `vtysh` mode vs full `frr-reload.py`

| Mode | Mechanism | When to use |
|---|---|---|
| `reload` (default) | Writes `frr.conf` and runs `frr-reload.py --reload` | General deployments where FRR owns the full static config |
| `incremental` | Computes exact set delta (`add` before `del`), applies via `vtysh -f`, then commits `frr.conf` | Nodes where an external health prober mutates live neighbor policy outside `frr.conf` |
| `none` or `--reload=false` | Requires `--nft=false`. Checks syntax and running networks with `vtysh` and writes only `frr.conf` | Stage configuration for maintenance |

## Linux `output` chain and VRF behavior

Local packets already hold an initial route decision when they enter netfilter `output`. Declaring `type route hook output priority mangle` forces the kernel to re-run FIB lookup whenever `meta mark set` modifies the packet mark.

On Linux VRF interfaces, ingress packets traverse `prerouting` twice (slave interface first, VRF master device second). The scaffold rule `meta iifkind "vrf" return` skips the second pass while keeping O(log n) interval-set lookup on the first pass.

## Package boundaries and dependency DAG

Per [ADR-0003](../adr/0003-adopt-vertical-slice-package-architecture.md), the Go module is split into command entrypoints under `cmd/` and four acyclic internal tiers enforced by `cmd/repoquality`:

```mermaid
flowchart TD
    Cmd["Tier 3: cmd/georoute, cmd/repoquality, cmd/cimetadata"] --> App["Tier 2: internal/app & internal/repoquality"]
    App --> Sources["Tier 1 Sources: internal/ripe, ipintel, providers, bgptools, extras"]
    App --> Targets["Tier 1 Targets: internal/frr, gobgp, iosxe"]
    App --> Telemetry["Tier 1 Observability: internal/telemetry"]
    Sources --> Core["Tier 0 Pure Domain: internal/cover, manifest, provenance"]
    Sources --> FSIO["Tier 0 File Safety: internal/fsio"]
    Targets --> Core
    Targets --> FSIO
    Targets --> Telemetry
    Telemetry --> FSIO
```

- **Pure domain packages** (`internal/cover`, `internal/manifest`, `internal/provenance`) contain zero HTTP, process, or filesystem imports.
- **Source and target vertical slices** never import each other directly; `internal/app` coordinates source ingestion and target dispatch.
