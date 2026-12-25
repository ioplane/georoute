---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Glossary

Canonical terms and abbreviations used across `georoute` source code, configuration, and runbooks.

| Term | Definition |
|---|---|
| **CIDR minimal cover** | The unique sorted set of pairwise-disjoint, non-sibling CIDR prefixes covering an exact set of IP addresses. Computed by `cover.Aggregate`. |
| **Control plane** | BGP route origination and peer advertisement managed via FRR (`bgpd`), GoBGP feeds, or Cisco IOS XE `route-map` policies. |
| **Data plane** | Packet classification and forwarding performed by Linux `nftables` interval sets (`inet pbr`), `fwmark`, and kernel policy routing (`ip rule`). |
| **Difference oracle** | Boundary-point verification in `verifyDifferenceOracle` checking `out == source \ blocklists` at `{first(p), last(p), first(p)-1, last(p)+1}` for every interval `p`. |
| **FRR marker block** | Two-space-indented comment pair (`! BEGIN-<CC>-FEED-V{4,6}` / `! END-<CC>-FEED-V{4,6}`) delimiting `georoute`-owned `network` lines inside `frr.conf`. |
| **`fwmark`** | Linux skb packet mark set in `nftables` (`meta mark set 0x201`) and matched by `ip rule fwmark 0x201 lookup 100`. |
| **JCS (RFC 8785)** | JSON Canonicalization Scheme producing deterministic UTF-8 JSON byte sequences for cryptographic signing in `internal/manifest`. |
| **Make-before-break** | Incremental update ordering where covering/added `network` statements execute before `no network` withdrawals, and `nftables` updates precede BGP advertisements. |
| **PBR** | Policy-Based Routing — selecting a kernel routing table by packet attributes (`fwmark`) rather than destination longest-prefix match in the main FIB alone. |
