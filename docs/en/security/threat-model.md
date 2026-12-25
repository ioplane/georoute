---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Security threat model

This document defines the trust boundaries, attack vectors, and fail-closed controls protecting `georoute` across feed ingestion, local file/subprocess operations, and remote router updates.

## Trust boundaries

```mermaid
flowchart TD
    subgraph Untrusted["Untrusted External Network Inputs"]
        RIPE["RIPE Stat HTTPS JSON"]
        IPIntel["IP Intelligence TLS 1.3 Pages"]
        BGPTools["bgp.tools CSV & JSONL"]
    end
    subgraph Guard["georoute Validation & Bounds Layer"]
        Caps["Byte Caps, CRC32 Gzip Check, Redirect & TLS 1.3 Policy"]
        CIDR["Strict Prefix Parser (/0 & 4in6 Rejection, Minimal Cover + Oracle)"]
    end
    subgraph Trusted["Local Host & Router Control Plane"]
        Files["O_NOFOLLOW 0600 Secrets + Atomic frr.conf (.georoute-frr.lock)"]
        Kernel["nft -f - (inet pbr) + vtysh -C / frr-reload.py"]
        IOSXE["IOS XE SSH (known_hosts + State Postcheck)"]
    end
    RIPE --> Caps
    IPIntel --> Caps
    BGPTools --> Caps
    Caps --> CIDR
    CIDR --> Files
    Files --> Kernel
    CIDR --> IOSXE
```

## Threats and fail-closed mitigations

| Threat | Consequence if unmitigated | Implemented control |
|---|---|---|
| Empty upstream response (`{"status":"ok","data":{}}`) | Wipes `nftables` sets and BGP advertisements, poisoning cache | `validateRIPEResponse` and `fetchIPIntel` reject empty resource sets before caching or applying |
| Default-route injection (`0.0.0.0/0`, `::/0`, or full-space merge) | Hijacks all BGP peer traffic onto one exit node | `validateSingleFeedResource`, `loadExtras`, `parseTable`, and `rejectZeroLengthPrefixes` reject `/0` before and after aggregation |
| Oversized HTTP response or gzip cache decompression bomb | Exhausts host RAM (OOM) | `io.LimitReader` enforces 32 MiB on RIPE/gzip, 4 MiB/page on IP intelligence, 1 MiB on extras/CA/exclude files, and checks gzip CRC32 trailers |
| HTTPS-to-HTTP redirect downgrade or credential echo | Exposes bearer tokens or accepts tampered prefix lists | `ipintel` and `bgptools` forbid redirects; RIPE `CheckRedirect` blocks HTTPS->HTTP downgrades; `ProblemError` redacts secrets |
| Symlink swap or permissive secret files | Discloses private keys or overwrites arbitrary host files | Secret readers (`readArtifact`, `LoadTokenFile`) enforce `O_NOFOLLOW`, regular files, exact `0600` mode, and `clear()` memory zeroization |
| Concurrent multi-country `frr.conf` clobber or partial reload | Loses sibling country routes or leaves FRR and disk diverged | Shared `.georoute-frr.lock` serializes read-splice-apply; `vtysh -C` runs before `nft`; detached rollback restores byte-exact backups |
| Unauthenticated IOS XE SSH host or echoed `show` false positive | MITM credential theft or silent router config failure | `knownhosts.New` host-key verification is mandatory; `stripEchoedShowLines` requires active router state lines and redacts password lines |
| Exposed runtime profiler on `--http-addr` | Leaks heap/goroutine metadata to adjacent network | `/debug/pprof/` is unmounted unless `--enable-pprof` is explicitly enabled |
