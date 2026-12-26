---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Architecture overview

This document explains how `georoute` keeps BGP route origination and Linux policy-based routing consistent from one country prefix snapshot. Target readers are network engineers and contributors modifying the apply pipeline.

## Problem statement

Country-split exit nodes require two synchronized prefix views:

1. **Control plane (BGP):** the exit node must advertise country prefixes to peers so remote nodes steer matching traffic toward it.
2. **Data plane (Linux kernel):** the exit node must forward matching packets out its local uplink without installing 10,000 static routes into the main FIB.

Installing static blackhole routes and running `redistribute static` bloats the main FIB and couples peer advertisements to local forwarding. `georoute` keeps the two planes separate while deriving both from the same exact minimal CIDR cover.

## Control-plane and data-plane topology

```mermaid
flowchart LR
    Feed["Prefix Source (RIPE Stat, IP Intelligence, or Multi-Source Sweep-Line)"] --> Agg["Minimal CIDR Cover + /0 Guard"]
    Agg --> Stage["1. Stage & vtysh -C Syntax Check"]
    Stage --> Nft["2. nft -f - Atomic Set Replace (inet pbr <cc>_v4 / <cc>_v6)"]
    Nft --> BGP["3. Atomic frr.conf Splice + frr-reload.py or vtysh -f"]
    Nft --> PBR["fwmark 0x201 -> ip rule -> table 100 -> Local Uplink"]
    BGP --> Peers["BGP UPDATE (Community 64512:201) -> Remote Peers"]
```

## Transaction ordering and multi-country locking

Multiple country instances (`georoute@ru`, `georoute@uz`) can run on the same host and share `/etc/frr/frr.conf`. Each cycle executes this sequence:

```mermaid
sequenceDiagram
    participant G as georoute
    participant L as .georoute-frr.lock
    participant V as vtysh -C
    participant N as nftables (inet pbr)
    participant F as FRR (frr.conf + bgpd)

    G->>L: Acquire shared exclusive flock (bounded wait)
    G->>F: Read current /etc/frr/frr.conf
    G->>V: Validate staged candidate (reload mode)
    G->>N: Atomic nft -f - flush + add element (<cc>_v4, <cc>_v6)
    G->>F: Commit atomic frr.conf + frr-reload.py (or incremental vtysh -f)
    alt FRR reload or batch fails
        G->>F: Restore byte-exact backup and resync FRR
    end
    G->>L: Release shared flock
```

Three invariants prevent routing loops and config corruption:

1. **Pre-validate before data-plane mutation:** `vtysh -C` checks candidate syntax before `nft` sets change.
2. **Update `nft` before BGP advertisement:** if BGP advertised a new prefix before `nft` marked it, incoming transit packets would miss the `fwmark` rule and follow the main table back to the peer.
3. **Detach commit and rollback from premature cancellation:** once live commit begins, rollback completes under a bounded detached context even if `SIGTERM` arrives mid-reload.

## Incremental `vtysh` mode vs full `frr-reload.py`

| Mode | Mechanism | When to use |
|---|---|---|
| `reload` (default) | Writes `frr.conf` and runs `frr-reload.py --reload` | General deployments where FRR owns the full static config |
| `incremental` | Computes exact set delta (`add` before `del`), applies via `vtysh -f`, then commits `frr.conf` | Nodes where an external health prober mutates live neighbor policy outside `frr.conf` |
| `none` | Writes `frr.conf` without invoking `frr-reload.py` or `vtysh` | Staged maintenance windows |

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
