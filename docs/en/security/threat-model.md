---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "architecture"
template: "../templates/architecture.md"
---

# Security threat model

This document is for operators who harden `georoute` and contributors who change its input or output paths. It defines the trust boundaries, the threats and the fail-closed controls. After reading it, you can deploy the controls, verify them and recover a signed feed safely.

## Problem statement

GeoRoute turns data from external networks into routing decisions. Three areas need protection:

1. Feed ingestion can receive malformed, oversized or forged data.
2. Local file and subprocess operations can expose secrets or leave partial state.
3. Remote router updates can reach the wrong host or apply only in part.

Each control fails closed: a failed check stops the dependent work.

## Trust boundaries

The SVG shows four zones: untrusted sources, the transport and parser guard, integrity controls, and the trusted host and router. Data crosses each boundary only after all checks of the previous zone pass.

![Security trust boundaries of georoute](../../assets/threat-model-boundaries.svg)

The Mermaid diagram shows the data path through these controls.

```mermaid
flowchart TD
    subgraph Untrusted["Untrusted external network inputs"]
        RIPE["RIPE Stat HTTPS JSON"]
        IPIntel["IP intelligence TLS 1.3 pages"]
        BGPTools["bgp.tools CSV and JSONL"]
    end
    subgraph Guard["georoute validation and bounds layer"]
        Caps["Byte caps, CRC32 gzip check, redirect and TLS 1.3 policy"]
        CIDR["Strict prefix parser: /0 and 4in6 rejection, minimal cover and oracle"]
    end
    subgraph Trusted["Local host and router control plane"]
        Files["O_NOFOLLOW 0600 secrets and atomic frr.conf (.georoute-frr.lock)"]
        Kernel["nft -f - (inet pbr) and vtysh -C / frr-reload.py"]
        IOSXE["IOS XE SSH (known_hosts and state postcheck)"]
    end
    RIPE --> Caps
    IPIntel --> Caps
    BGPTools --> Caps
    Caps --> CIDR
    CIDR --> Files
    Files --> Kernel
    CIDR --> IOSXE
```

## Control plane API trust boundary

> **Availability:** The `main` branch contains the control plane API (#54, #49, #55) and the operator CLI `grctl` (#60, #61). The API is off by default until an operator configures a listener. This section defines the required controls.

[ADR-0007](../adr/0007-control-plane-api-contract.md) adds a remote control path. A control request is untrusted input until all checks pass. The path has its own zones, from Zone C0 to Zone C4. They do not replace Zone 0 to Zone 3.

![Trust boundaries of the georoute control plane API](../../assets/control-plane-trust-boundaries.svg)

| Zone | Content | Condition for the next zone |
|---|---|---|
| C0: clients | Operators with `grctl`, automation jobs | None. Each request is untrusted |
| C1: transport guard | TLS 1.3, optional client certificate, local Unix socket, size and load limits | The connection and the request are within the limits |
| C2: auth and policy | Signature, replay guard, roles, separation of duties, idempotency, audit log | The policy permits the operation |
| C3: operations | Interface `Operations` between `internal/controlplane` and `internal/app` | The request contains only typed values |
| C4: execution | `flock`, circuit breaker, `commitPair`, IOS XE revert timer | None. This zone changes the targets |

| Threat | Consequence if unmitigated | Required control |
|---|---|---|
| Replay of a captured request | A second route change or a repeated read | The server registers `(key_id, nonce)` atomically and permits a time difference of 60 seconds |
| Changed body, target or `Idempotency-Key` | The server executes an operation that the operator did not sign | The signature covers the audience, the operation, the body digest and the key |
| Duplicate authentication headers | A proxy and the server read different values | The server rejects each duplicate and never joins values |
| Retry after a lost response | The server executes one mutation twice | A durable record binds the `Idempotency-Key` to the body digest, the operation and `wire_protocol` |
| Different access rules on two transports | A client selects the weaker transport | One function applies the roles and the separation of duties on gRPC, HTTP/REST and the Unix socket |
| Approval by the requester | One stolen key bypasses the circuit breaker | The server compares principals. The approval binds one candidate digest and works once |
| Many or large requests before authentication | Exhausted memory, processor or state store | Limits for the body, headers, connections and rate. Only a valid signature creates a record |
| Direct access to a target | A change without a lock, circuit breaker or rollback | `internal/controlplane` must not import a target slice or `internal/app` |
| Full or damaged state store | A replay or a second execution | The server rejects each request that needs a record |
| Lost administrator keys | No principal can revoke or approve a key | The host administrator runs `georoute --control-plane-recover-keys=<file>` offline. The API has no equivalent |
| Misuse of the recovery command | An attacker replaces the administrators | The command needs a host shell, a free daemon lock and a `0600` file with the correct owner, opened with `O_NOFOLLOW`. It writes `bootstrap.recover_keys` to the audit log |
| Forged local audit record | A remote action looks like a host action | The server never accepts `wire_protocol = "local"` from a request. It rejects the principal `local-host-admin` as a subject |
| Stolen or old automation key | An attacker runs operations as the automation job | The rotation overlaps two keys without downtime. Two `key-admin` principals add a key, and one revokes the old key |
| Automation secret in a request or a log | A reader of the traffic or the log gets the key | The API never carries the secret. The host and each client read it from a `0600` file |

Procedures:

1. [Recover lost administrator keys](../specs/control-plane-api.md#recover-lost-administrator-keys): stop the daemon, install at least two fresh public keys, run the command and start the daemon.
2. [Rotate an automation key](../specs/control-plane-api.md#rotate-an-automation-key): add the new key, deploy the secret, verify requests with the new `key_id` and revoke the previous key.

Residual risks:

- A user with write access to the state directory can change the key registry and the audit log.
- A host administrator can replace all `key-admin` keys. Host access is the trust anchor of the key registry.
- Two operators who act together can approve a harmful override. The audit log records both principals.
- Each daemon has its own key registry. A stolen key works on each node until an administrator revokes it there.

The [control plane API reference](../specs/control-plane-api.md) defines the exact limits, headers and roles.

## Signed feed publication and recovery

The v1 manifest authenticates the SHA-256 digest of the RFC 8785 canonical feed with HMAC-SHA-256. The digest identifies the content. Signing the same content again changes the salt and the manifest.

GeoRoute publishes a signed pair in four stages:

1. **Check the configured paths:**
   - Before loading sources, GeoRoute rejects outputs and signing keys inside the provider and `bgp.tools` cache directories.
   - In a shared physical directory, artifact file names must use only ASCII and differ without regard to case. This prevents collisions from Unicode normalization.
2. **Stage both files:**
   - After signing, GeoRoute shares a directory handle only for identical parent paths. It preserves `..` after symbolic links.
   - Before staging, it checks both open directories against their paths.
   - It also checks both destinations against the other artifacts, including the key and the last-success file.
   - It uses the same handles through cleanup and rollback.
   - It preserves ownership and permissions. It calls `fsync` on both staged files before replacing either one.
3. **Replace the pair:**
   - GeoRoute saves the previous feed with a hard link and renames the feed.
   - Before renaming the manifest, it checks that the manifest path does not identify the new feed.
   - After both renames, it removes the snapshot and syncs both parent directories.
4. **Roll back on failure:**
   - If this check or the manifest rename fails, GeoRoute restores the previous feed by atomic rename. On first publication, it removes the new feed.
   - If rollback fails, it reports both errors and stops the refresh loop.

### Failure states

| Event | Final state | Signal or action |
|---|---|---|
| A process crash between renames | The pair can be mixed. Each single rename is atomic. | Verify the pair |
| A system crash or power loss before both directory syncs complete | Either rename can be lost | Verify the pair |
| A directory sync failure after both renames | The new pair stays in place. Its durability is uncertain. | GeoRoute reports the error |
| A reader opens the files between renames | The reader can see different generations | `--verify-manifest` fails |

`--verify-manifest` reads the manifest, authenticates the feed and reads the manifest again. A digest or MAC mismatch, a read error or any change in manifest bytes fails verification. Verification covers only the bytes read. A later open can see another feed.

### Recovery

1. After a crash, power loss, failed rollback or directory sync error, stop imports.
2. Verify the pair with `--verify-manifest`.
3. If verification fails, restore a known valid pair or republish both files before retrying.

### Path stability

Parent directories and symlink targets of all configured output and cache paths must remain stable throughout each refresh cycle. The rule applies to these paths:

- `--target-output`
- `--manifest-out`
- `--last-success-file`
- `--bgptools-output`
- all cache directories

## Source transport and cache integrity

Transport rules:

- RIPE requires HTTPS for the initial URL and every redirect.
- RIPE, provider and `bgp.tools` HTTPS clients require TLS 1.3 by default.
- `--allow-tls12-sources` (`GEOROUTE_ALLOW_TLS12_SOURCES=true`) permits TLS 1.2 across these clients. This increases exposure to legacy protocol configurations. Enable it only while a mirror needs it.
- Certificate verification stays mandatory. IP intelligence still requires TLS 1.3.

GeoRoute can use stale data only if all these conditions hold:

- The failure is HTTP `408`, `429`, `5xx` or a transient network failure, including a request timeout.
- The parent run remains active.
- The verified snapshot matches the credential-bound request.
- The snapshot is no older than `--cache-max-stale-age`. Zero disables fallback.

These events cannot trigger fallback:

- Cancellation and TLS failures.
- Permanent client errors, including `401` and `403`.
- Invalid or oversized HTTP `200` payloads. The size limit takes precedence even when the same read reports a timeout.
- Corrupt cache entries.

HTTP `304` cannot renew a missing, changed or corrupt generation. GeoRoute fails without a second request.

RIPE rejects symlinks in the cache path. It locks the parent directory. It uses the same directory descriptor to recheck the generation, create the temporary file and rename it.

## Threats and fail-closed mitigations

| Threat | Consequence if unmitigated | Implemented control |
|---|---|---|
| Empty upstream response (`{"status":"ok","data":{}}`) | Wipes `nftables` sets and BGP advertisements and poisons the cache | `validateRIPEResponse` and `fetchIPIntel` reject empty resource sets before caching or applying |
| Default-route injection (`0.0.0.0/0`, `::/0`, or full-space merge) or unmasked/4in6 provider CIDRs | Hijacks all BGP peer traffic or shifts route boundaries via host-bit repair | `validateSingleFeedResource`, `loadExtras`, `parseTable`, `ParseNetworkOrRange`, `appendIPInfoASNPrefix` and post-aggregation `rejectZeroLengthPrefixes` reject `/0` and 4-in-6. `IP2Location` `*IPV6.CSV` unmaps only bounded `::ffff:0:0/96` ranges in total order. |
| Synthetic or unallocated country collision (`--country=OT` or `ZZ`, or `"OT"` in external feeds) | Inverts collapsed foreign carve-outs into target routes | `ValidateCountry`, `ValidateTargetCountry` and `EffectiveCountry` reject `"ZZ"` and reserve `"OT"` strictly for internal foreign complement intervals |
| Malformed, duplicate-key, short-row, or `AS0` origin ASN coercion (`OriginASN -> 0`) | Bypasses RFC 6811 RPKI VRP `Invalid` origin checks or drops VPN exclusions | `ParseASNOptional`, strict CSV field counts and `encoding/json/v2` duplicate-key rejection fail closed with `ErrFormat`. A missing or empty `/v1/asns` aborts the cycle when `--policy-by-provider` or `--exclude-provider-types` is active. |
| Oversized HTTP response, silent stream truncation, or gzip cache decompression bomb | Exhausts host RAM (OOM) or accepts a partially truncated prefix dump | `+1`-byte `LimitReader` and `boundedReadVerifier` checks enforce 32 MiB on RIPE and gzip (with a CRC32 trailer check), 4 MiB per page on IP intelligence, 16 MiB on BGPKIT, 1 MiB on extras, CA and exclude files, and 1 GiB on decompressed provider dumps |
| HTTPS-to-HTTP redirect downgrade, broad auth fallback, or credential echo | Exposes bearer or query tokens, or masks transport MITM and `5xx` via open-feed fallback | `ipintel` and `bgptools` forbid redirects. RIPE and provider `CheckRedirect` block HTTPS->HTTP downgrades. Provider redirects strip `Referer` and cross-host `Authorization`. `ProblemError` and `redactProviderError` scrub raw and URL-encoded secrets. IPLocate open fallback triggers strictly on typed HTTP `401`/`403` with isolated cache keys. |
| Symlink swap or permissive secret files | Discloses private keys or overwrites arbitrary host files | Secret readers (`readArtifact`, `LoadTokenFile`) enforce `O_NOFOLLOW`, regular files, exact `0600` mode and `clear()` memory zeroization |
| Concurrent multi-country `frr.conf` clobber or partial reload | Loses sibling country routes or leaves FRR and disk diverged | Shared `.georoute-frr.lock` serializes read-splice-apply. `vtysh -C` runs before `nft`. Detached rollback restores byte-exact backups. |
| Unverified IOS XE host or echoed commands | Credential theft or undetected partial apply | GeoRoute requires `known_hosts`, compares a separate running-config read with the candidate and omits SSH output from errors |
| Remote profiling | Heap data leak | `--enable-pprof` requires a loopback `--http-addr` in daemon mode |
| Lost probes | Missed failures | The daemon exits on bind or HTTP serving failure |
| Stale readiness | False success | A failed `last-success` write blocks readiness until the next successful write |

HTTP and pprof default to off. The CLI and HTTP server both validate the profiling address. GeoRoute binds `localhost` to `127.0.0.1` without DNS.

## Hardening examples

> **Warning:** Do not overwrite an existing key. A new key invalidates every manifest that the previous key signed.

Create the first manifest key. `set -C` stops the command if the file exists:

```bash
sudo sh -c 'umask 077; set -C; openssl rand -hex 32 > /etc/georoute/manifest.key'
```

To replace an existing key, write a new file and switch to it atomically. Follow the [key rotation procedure](../manifest-and-diff.md#rotate-the-manifest-key).

Check the mode and type of each secret file:

```bash
sudo stat -c '%a %F' /etc/georoute/manifest.key /etc/georoute/ipintel.token
```

Expected output after both files have content:

```text
600 regular file
600 regular file
```

Enforce TLS 1.3 for one run, even if the environment sets `GEOROUTE_ALLOW_TLS12_SOURCES=true`:

```bash
sudo georoute --country=UZ --allow-tls12-sources=false --dry-run
```

## Component boundaries

| Component | Security responsibility |
|---|---|
| `internal/app` | Startup validation, artifact path checks, signed pair publication |
| `internal/ipintel` | TLS 1.3 client, token file, page limits, error redaction |
| `internal/cover` | Prefix rules, minimal cover, difference oracle |
| `internal/manifest` | JCS digest, key derivation, MAC verification |
| `internal/frr` | Shared lock, syntax check, rollback |
| `internal/iosxe` | Host verification, configuration postcheck |

## Verification

Authenticate a signed feed before each import:

```bash
sudo georoute \
  --verify-manifest=/var/lib/georoute/uz-feed.manifest \
  --verify-feed=/var/lib/georoute/uz-feed.json \
  --manifest-key-file=/etc/georoute/manifest.key
```

Expected result: exit code `0`. Any other exit code means that you must not import the feed.

Run the race tests and the vulnerability scan inside the development container:

```bash
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

Expected result: both commands exit with code `0`.

## Related documents

- [ADR-0007: Expose the control plane through one Protobuf contract, two transports and one policy path](../adr/0007-control-plane-api-contract.md)
- [Control plane API reference](../specs/control-plane-api.md)
- [Signed GoBGP manifests and CIDR set diffing](../manifest-and-diff.md)
- [IP intelligence client](../ipintel-client.md)
- [Multi-source inputs and priorities](../data-sources.md)
- [Go coding style and verification standard](../standards/coding-style.md)
