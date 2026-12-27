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

## Signed feed publication and recovery

The v1 manifest authenticates the SHA-256 digest of the RFC 8785 canonical feed with HMAC-SHA-256.
The digest identifies the content. Signing the same content again changes the salt and the manifest.

1. Before loading sources, GeoRoute rejects outputs and signing keys inside the provider and
   bgp.tools cache directories. In a shared physical directory, artifact file names must use only
   ASCII and differ without regard to case. This prevents collisions from Unicode normalization.
2. After signing, GeoRoute shares a directory handle only for identical parent paths. It preserves
   `..` after symbolic links. Before staging, it checks both open directories against their paths
   and both destinations against the other artifacts, including the key and the last-success file.
   It uses the same handles through cleanup and rollback. It preserves ownership and permissions
   and calls `fsync` on both staged files before replacing either one.
3. GeoRoute saves the previous feed with a hard link and renames the feed. Before renaming the
   manifest, it checks that the manifest path does not identify the new feed. After both renames,
   it removes the snapshot and syncs both parent directories.
4. If this check or the manifest rename fails, GeoRoute restores the previous feed by atomic rename or removes the
   new feed on first publication. It reports both errors if rollback fails and stops the refresh loop.

Each rename is atomic. A process crash between renames can leave a mixed pair. A system crash or power
loss before both directory syncs complete can lose either rename. If a directory sync fails after both
renames, GeoRoute reports the error and leaves the new pair in place. Its durability is uncertain.

Readers can see different generations between renames. `--verify-manifest` reads the manifest,
authenticates the feed and reads the manifest again. A digest or MAC mismatch, a read error or any change in
manifest bytes fails verification. Verification covers only the bytes read. A later open can see another feed.

After a crash, power loss, failed rollback or directory sync error, stop imports and verify the pair.
If verification fails, restore a known valid pair or republish both files before retrying.

Parent directories and symlink targets of all configured output and cache paths must remain stable
throughout each refresh cycle. This applies to paths set by `--target-output`, `--manifest-out`,
`--last-success-file` and `--bgptools-output`, and to cache directories.

## Source transport and cache integrity

RIPE requires HTTPS for the initial URL and every redirect.
RIPE, provider and `bgp.tools` HTTPS clients require TLS 1.3 by default.
`--allow-tls12-sources` (`GEOROUTE_ALLOW_TLS12_SOURCES=true`) permits TLS 1.2 across these clients.
This increases exposure to legacy protocol configurations. Enable it only while a mirror needs it.
Certificate verification stays mandatory. IP intelligence still requires TLS 1.3.

Only HTTP `408`, `429`, `5xx` and transient network failures, including request timeouts, allow stale data.
The parent run must remain active. The verified snapshot must match the credential-bound request
and be no older than `--cache-max-stale-age`. Zero disables fallback.
Cancellation, TLS failures, permanent client errors (including `401` and `403`), invalid or oversized
HTTP `200` payloads and corrupt cache entries cannot trigger fallback.
The size limit takes precedence even when the same read reports a timeout.
HTTP `304` cannot renew a missing, changed or corrupt generation. GeoRoute fails without a second request.
RIPE rejects symlinks in the cache path. It locks the parent directory and uses the same directory
descriptor to recheck the generation, create the temporary file and rename it.

## Threats and fail-closed mitigations

| Threat | Consequence if unmitigated | Implemented control |
|---|---|---|
| Empty upstream response (`{"status":"ok","data":{}}`) | Wipes `nftables` sets and BGP advertisements, poisoning cache | `validateRIPEResponse` and `fetchIPIntel` reject empty resource sets before caching or applying |
| Default-route injection (`0.0.0.0/0`, `::/0`, or full-space merge) or unmasked/4in6 provider CIDRs | Hijacks all BGP peer traffic or shifts route boundaries via host-bit repair | `validateSingleFeedResource`, `loadExtras`, `parseTable`, `ParseNetworkOrRange`, `appendIPInfoASNPrefix`, and post-aggregation `rejectZeroLengthPrefixes` reject `/0` and 4-in-6 (`IP2Location` `*IPV6.CSV` unmaps only bounded `::ffff:0:0/96` ranges in total order) |
| Synthetic or unallocated country collision (`--country=OT` or `ZZ`, or `"OT"` in external feeds) | Inverts collapsed foreign carve-outs into target routes | `ValidateCountry`, `ValidateTargetCountry`, and `EffectiveCountry` reject `"ZZ"` and reserve `"OT"` strictly for internal foreign complement intervals |
| Malformed, duplicate-key, short-row, or `AS0` origin ASN coercion (`OriginASN -> 0`) | Bypasses RFC 6811 RPKI VRP `Invalid` origin checks or drops VPN exclusions | `ParseASNOptional`, strict CSV field counts, and `encoding/json/v2` duplicate-key rejection fail closed with `ErrFormat`; missing or empty `/v1/asns` aborts when `--policy-by-provider` or `--exclude-provider-types` is active |
| Oversized HTTP response, silent stream truncation, or gzip cache decompression bomb | Exhausts host RAM (OOM) or accepts a partially truncated prefix dump | `+1`-byte `LimitReader` / `boundedReadVerifier` checks enforce 32 MiB on RIPE/gzip (with CRC32 trailer check), 4 MiB/page on IP intelligence, 16 MiB on BGPKIT, 1 MiB on extras/CA/exclude files, and 1 GiB on decompressed provider dumps |
| HTTPS-to-HTTP redirect downgrade, broad auth fallback, or credential echo | Exposes bearer/query tokens or masks transport MITM/5xx via open-feed fallback | `ipintel` and `bgptools` forbid redirects; RIPE and provider `CheckRedirect` block HTTPS->HTTP downgrades, and provider redirects strip `Referer` and cross-host `Authorization`; `ProblemError` and `redactProviderError` scrub raw and URL-encoded secrets; IPLocate open fallback triggers strictly on typed HTTP `401`/`403` with isolated cache keys |
| Symlink swap or permissive secret files | Discloses private keys or overwrites arbitrary host files | Secret readers (`readArtifact`, `LoadTokenFile`) enforce `O_NOFOLLOW`, regular files, exact `0600` mode, and `clear()` memory zeroization |
| Concurrent multi-country `frr.conf` clobber or partial reload | Loses sibling country routes or leaves FRR and disk diverged | Shared `.georoute-frr.lock` serializes read-splice-apply; `vtysh -C` runs before `nft`; detached rollback restores byte-exact backups |
| Unverified IOS XE host or echoed commands | Credential theft or undetected partial apply | Require `known_hosts`, compare a separate running-config read with the candidate, and omit SSH output from errors |
| Remote profiling | Heap data leak | `--enable-pprof` requires a loopback `--http-addr` in daemon mode. |
| Lost probes | Missed failures | The daemon exits on bind or HTTP serving failure. |
| Stale readiness | False success | A failed `last-success` write blocks readiness until the next successful write. |

HTTP and pprof default to off. The CLI and HTTP server both validate the profiling address.
GeoRoute binds `localhost` to `127.0.0.1` without DNS.
