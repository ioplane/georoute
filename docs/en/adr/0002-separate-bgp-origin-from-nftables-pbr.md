---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "accepted"
date: "2026-06-15"
---

# ADR-0002: Separate BGP route origination from nftables policy routing

- **Status:** Accepted
- **Date:** 2026-06-15

## Context

An exit node serving ~10,000 aggregated country prefixes must advertise those prefixes to BGP peers while forwarding matching transit and local packets through a country-local uplink. Installing 10,000 static routes into the Linux main FIB and redistributing them into FRR pollutes every local route lookup and prevents selective client policy routing.

## Decision

1. Originate BGP advertisements in FRR via marker-bounded `network <cidr> route-map MARK-<CC>-EXIT` statements with `no bgp network import-check`.
2. Classify data-plane traffic via tree-indexed `nftables` interval sets (`inet pbr <cc>_v4`, `<cc>_v6`) that set `fwmark`, paired with a single `ip rule` and a single default route in a dedicated kernel routing table.
3. Enforce strict transaction ordering on every cycle: pre-validate staged FRR syntax (`vtysh -C`) first, apply `nft -f -` second, and reload/update FRR third under a shared `.georoute-frr.lock`.

## Consequences

- The main Linux FIB remains compact regardless of country feed size, and `nftables` interval matching runs in O(log n).
- Operators must provision the one-time static `pbr.nft` scaffold, `ip rule`, dedicated routing table default route, and `frr.conf` markers at node bootstrap.

## Alternatives

| Alternative | Reason not chosen |
|---|---|
| Static kernel routes + BGP `redistribute static` | Bloats main FIB with thousands of routes and couples local forwarding to peer advertisements |
| BGP advertisement before `nftables` update | Opens a transient routing loop window where peers deliver traffic that misses the local `fwmark` |

## Evidence

- Implemented in [../../../main.go](../../../main.go), [../../../rollback.go](../../../rollback.go), and [../../../incremental.go](../../../incremental.go); architecture details in [../architecture/overview.md](../architecture/overview.md).
