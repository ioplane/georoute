---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# ocserv split-tunnel profile reference

This reference is for developers who implement the `ocserv` target and for operators who deploy its profiles. It defines every directive, flag, limit and verification rule of the route profile. Use it to create, verify and install a profile for one access group.

> **Availability:** This contract precedes its implementation in issue #26. A `georoute` binary without `--ocserv-group` rejects the `--target=ocserv` commands in this document. Check `georoute --help` before you use them.

[ADR-0005](../adr/0005-ocserv-split-tunnel-export-contract.md) gives the reasons for this contract. The words `must`, `must not` and `can` are normative.

## Terms

| Term | Meaning |
|---|---|
| `ocserv` | OpenConnect virtual private network (VPN) server |
| IoSigil | External service that authenticates VPN users and issues their access profiles |
| OIDC | OpenID Connect. IoSigil sends the access profile in the `groups` claim |
| Profile | File with `route =` and `no-route =` directives for one group |
| Group file | File `/etc/ocserv/config-per-group/<group>` that `ocserv` reads |
| Pair | Profile and its signed manifest |

## Responsibility boundary

```mermaid
flowchart LR
    Geo["GeoRoute: --target=ocserv"] -->|"Profile and manifest"| Deploy["Deployment pipeline"]
    Deploy -->|"Verified group file"| Server["ocserv"]
    User["VPN client"] -->|"Login"| Sigil["IoSigil"]
    Sigil -->|"groups claim: uz-split"| Server
    Server -->|"Split routes"| User
```

| Component | Must | Must not |
|---|---|---|
| GeoRoute | Calculate the cover, check the limits and write the profile | Edit `/etc/ocserv/ocserv.conf`, use OIDC or TLS credentials, write `dns`, `ipv4-network` or another non-route option, reload or signal `ocserv` |
| IoSigil | Issue the group name in the `groups` claim | Calculate prefixes or write route files |
| Deployment pipeline | Verify the pair before installation | Install an unverified profile |

### Group file behavior

- A group file contains flat options only. `ocserv` has no `include` directive.
- The `route` and `no-route` directives of a group file replace the global route directives for members of the group when `append-routes` is disabled (the default). If your `ocserv` version supports `append-routes`, keep it disabled so global routes are not appended.
- The group inherits non-route options from `ocserv.conf` if the group file omits them.
- `ocserv` reads the group file at each new client login. No daemon restart is necessary.
## Profile format

A profile is a UTF-8 file with this structure:

1. One metadata comment.
2. One or more `route = <CIDR>` lines, IPv4 before IPv6.
3. The `no-route = <CIDR>` lines, IPv4 before IPv6.

### Encoding

- Each line must end with LF (`0x0A`). The last byte of the file must be LF.
- A byte order mark, CR (`0x0D`), trailing spaces and empty lines are not valid.
- Each directive has one space before and one space after `=`.

### Metadata comment

Line 1 has exactly this form:

```text
# georoute target=ocserv schema=1 country=<CC> group=<GROUP> expansion=0
```

| Field | Value |
|---|---|
| `target` | Exactly `ocserv` |
| `schema` | Exactly `1` |
| `country` | Two uppercase ASCII letters |
| `group` | Value of `--ocserv-group` |
| `expansion` | Exactly `0` |

The comment contains no timestamp. The same prefixes and flags must give the same bytes.

### Route directives

| Rule | `route =` | `no-route =` |
|---|---|---|
| IPv4 form | `a.b.c.d/len`. A dotted netmask is not valid | Same |
| IPv6 form | RFC 5952 address and prefix length | Same |
| Order | Ascending numeric network address, then ascending prefix length, in each family | Same |
| Aggregation | Minimal CIDR cover | Canonical source blocks from `rfc6890 ∪ exclude ∪ mgmt` without duplicates or contained prefixes |
| Forbidden values | `default`, `0.0.0.0/0`, `::/0`, IPv4-mapped IPv6 (`::ffff:0:0/96`) | Same |

GeoRoute deduplicates and drops contained prefixes over the union `rfc6890 ∪ exclude ∪ mgmt` (filtered by `--ocserv-family`) before counting the `no-route =` budget. It must not merge adjacent `no-route =` blocks. For example, `224.0.0.0/4` and `240.0.0.0/4` stay separate lines so each line remains traceable to its source block.

`--ocserv-family` selects the address families. Both directive types must contain only prefixes of the selected families.

## Route calculation

`S` is the set of target-country addresses in the families selected by `--ocserv-family` before all exclusions. If a policy filter is active, `S` contains only addresses of the selected policies.

| Order | Protected set | Source | Subtracted from `route =` | Written to `no-route =` |
|---:|---|---|---|---|
| 1 | `rfc6890` | Built-in special-use blocks | Yes | Yes |
| 2 | `exclude` | `--ocserv-exclude-file` | Yes | Yes |
| 3 | `mgmt` | `--ocserv-mgmt-cidrs` | Yes | Yes |
| 4 | `block` | Addresses with the provenance result `block` | Yes | No |

- `route` must equal `S \ (rfc6890 ∪ exclude ∪ mgmt ∪ block)`.
- `no-route` must equal `rfc6890 ∪ exclude ∪ mgmt`, limited to the selected families.
- A `block` address must not appear in `no-route =` unless another protected set contains it.
- `expansion = 0` means that `route =` never contains an address outside `S`.
- GeoRoute must check these rules before publication. If a check fails, it must publish nothing.

Lossy compaction is not part of schema `1`. Issue #27 can define it as an opt-in mode.

### Special-use blocks

GeoRoute always applies these blocks to the `ocserv` target, even without `--exclude-special-use`. `SpecialUsePrefixes` in [merge.go](../../../internal/provenance/merge.go) defines them.

| Family | Blocks |
|---|---|
| IPv4 (11) | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4` |
| IPv6 (7) | `::/128`, `::1/128`, `64:ff9b::/96`, `100::/64`, `fc00::/7`, `fe80::/10`, `ff00::/8` |

- `--strict-ipv6-global` adds all IPv6 space outside `2000::/3`.
- `--exclude-documentation` adds the RFC 5737 and RFC 3849 documentation prefixes.

## Flags and environment variables

A CLI flag takes precedence over its environment variable. An empty variable selects the default.

### New flags

| Flag | Environment variable | Default | Constraint | Purpose |
|---|---|---|---|---|
| `--ocserv-group` | `GEOROUTE_OCSERV_GROUP` | `""` | Required. `^[a-z0-9][a-z0-9._-]{0,63}$` | Sets the group name |
| `--ocserv-family` | `GEOROUTE_OCSERV_FAMILY` | `all` | `all`, `ipv4` or `ipv6` | Selects the address families |
| `--ocserv-exclude-file` | `GEOROUTE_OCSERV_EXCLUDE_FILE` | `""` | Required. Canonical CIDR file that is not empty | Supplies the `exclude` set |
| `--ocserv-mgmt-cidrs` | `GEOROUTE_OCSERV_MGMT_CIDRS` | `""` | Comma-separated canonical CIDRs or an absolute file path | Supplies the `mgmt` set |
| `--ocserv-max-routes` | `GEOROUTE_OCSERV_MAX_ROUTES` | None | Required integer greater than `0` | Limits the total number of `route =` lines |
| `--ocserv-max-no-routes` | `GEOROUTE_OCSERV_MAX_NO_ROUTES` | `64` | Integer greater than `0` | Limits the total number of `no-route =` lines |

- The group pattern rejects `/`, the name `..`, a leading `.` or `-`, whitespace, control characters, uppercase letters and non-ASCII characters. It prevents path traversal.
- The two limits accept decimal integers only. They count both address families together.
- A value of `--ocserv-mgmt-cidrs` that starts with `/` selects a file. Any other value is a CIDR list.
- Put the public address of the VPN server and all management networks in `--ocserv-mgmt-cidrs`.

### Existing flags

| Flag | Rule for this target |
|---|---|
| `--target` | `ocserv` |
| `--mode` | Must be `render` |
| `--target-output` | Profile path, or `-` for stdout without a manifest |
| `--manifest-out` | Optional manifest path. It must differ from the profile path |
| `--manifest-key-file` | Key file with mode `0600` |
| `--verify-manifest`, `--verify-feed` | Manifest path and profile path for verification |

## Limits

| Object | Limit | Result of a violation |
|---|---|---|
| `route =` lines | From `1` to `--ocserv-max-routes` | Exit code `1`, no publication |
| `no-route =` lines | Up to `--ocserv-max-no-routes` | Exit code `1`, no publication |
| Profile | 1 MiB | Exit code `1`, no publication |
| Manifest | 4 KiB | Exit code `1`, no publication |

GeoRoute must not truncate a list or publish a part of a profile. The previous pair stays in place.

### Client budgets

| Client | Documented behavior | GeoRoute operational starting point for `--ocserv-max-routes` |
|---|---|---|
| Cisco Secure Client, AnyConnect | The 5.1 admin guide documents 200 routes per IP protocol as a client UI display limit and recommends OS tools for larger tables. Actual route ceilings depend on client version and OS | `150` for one family or `180` for both families (validate on the target fleet) |
| Native OpenConnect on Linux, macOS or Android | Bounded by operating system route table size and login latency | Up to `4096` (validate on the target fleet) |

- The starting values above are GeoRoute operational recommendations, not hard vendor limits. Validate them on a test client before production use.
- `--ocserv-max-routes` and `--ocserv-max-no-routes` are independent limits. To enforce a combined ceiling `B` across both directive types, choose `--ocserv-max-routes + --ocserv-max-no-routes <= B`.
- `ocserv` 0.10.6 and later stores route directives in dynamic arrays. It has no fixed `MAX_CONFIG_ENTRIES` limit.
- If one group serves several client types, use the smallest validated budget.

## Signature and publication

The manifest contains the fields `sha256`, `salt` and `hmacSha256`. The [manifest reference](../manifest-and-diff.md) defines them.

| Parameter | Value |
|---|---|
| Signed payload | Exact profile bytes, including the final LF |
| Salt | 16 random bytes |
| HKDF-SHA-256 `info` | `georoute-ocserv-manifest-v1` |
| Derived key | 32 bytes |
| HMAC-SHA-256 input | The raw 32-byte SHA-256 digest |

HKDF is the key derivation function from RFC 5869. A manifest from a GoBGP domain must fail verification for this target.

GeoRoute publishes the pair with `commitPair` ([artifacts.go](../../../internal/app/artifacts.go), lines 896-937) using two atomic `rename` calls:

1. It keeps hard-link snapshots of the previous files.
2. It renames the profile.
3. It renames the manifest. This rename makes the new pair visible.
4. It verifies file identity, calls `syncDir`, verifies published bytes and removes the snapshots.

Failure behavior:

- Before the first `rename` succeeds, the previous pair stays untouched. If a step after the first `rename` or the manifest rename itself fails, GeoRoute attempts to restore the previous profile.
- If identity or byte verification after the manifest rename fails, GeoRoute attempts to restore both the previous manifest and the previous profile.
- If `syncDir` or snapshot removal fails after identity and bytes pass, the new pair can remain visible on disk while GeoRoute returns an error and does not update the circuit breaker baseline.
- After a crash between the renames, the new profile can stay with the old manifest. Verification rejects this pair.

> **Freshness:** A manifest proves integrity and origin, but not freshness. The profile contains no timestamp, and circuit breaker baseline age does not prove when a signed pair was generated. Enforce freshness from trusted deployment metadata and a maximum artifact age before installation.

## Verification and installation

```mermaid
sequenceDiagram
    participant G as GeoRoute
    participant D as Deployment pipeline
    participant O as ocserv
    participant C as VPN client
    G->>D: Publish profile and manifest
    D->>D: Copy the pair to a private directory
    D->>D: Verify with --target=ocserv
    alt Verification fails
        D->>D: Keep the current group file
    else Verification passes
        D->>O: Replace the group file atomically
        C->>O: Log in with the OIDC group
        O->>O: Read the group file
        O->>C: Send split routes
    end
```

The next diagram shows the trust zones of `georoute`. Zone 2 contains the signed manifest and the atomic file replacement. The RFC 8785 digest in Zone 2 applies to GoBGP feeds. An `ocserv` profile uses its exact bytes instead.

![Trust boundaries of georoute](../../assets/threat-model-boundaries.svg)

The verifier and deployment pipeline must follow these rules:

- Take `--target=ocserv` from trusted configuration and never from the file content.
- Read the manifest, the profile and then the manifest again. A changed manifest is an error.
- Compare the HMAC in constant time.
- Parse line 1 of the verified profile and confirm exact equality of `target=ocserv`, `schema=1`, `country=<CC>`, `group=<GROUP>` and `expansion=0` against trusted destination configuration. If any field differs, stop and keep the current group file. This prevents installing a valid signed profile of another group when groups share one manifest key.

### Deployment options

| Option | Procedure | Non-route options |
|---|---|---|
| Direct | Install the verified profile as the group file | Inherited from `ocserv.conf` |
| Combined | Verify the profile, then join it with a static file | From the static file and `ocserv.conf` |

The manifest does not cover a combined file. The pipeline must verify the profile before it joins the files. The static file must not contain `route` or `no-route`.

### Deployment checks

Complete these checks on a test group before production use:

1. Confirm that the installed `ocserv` version maps the OIDC `groups` claim to the session group and that `append-routes` is disabled.
2. Log in and compare the client routes with the profile.
3. Confirm that the VPN endpoint and the management networks stay outside the tunnel.
4. If a `dns` address is inside a `no-route =` block, confirm that the client can reach it.

## Examples

### Create a profile

This command creates and signs a profile for the group `uz-split`:

```bash
sudo georoute \
  --country=UZ \
  --target=ocserv \
  --mode=render \
  --ocserv-group=uz-split \
  --ocserv-family=all \
  --ocserv-exclude-file=/etc/georoute/protected.txt \
  --ocserv-mgmt-cidrs=203.0.113.10/32,2001:db8:ffff::10/128 \
  --ocserv-max-routes=180 \
  --ocserv-max-no-routes=64 \
  --target-output=/var/lib/georoute/uz-split.conf \
  --manifest-out=/var/lib/georoute/uz-split.manifest \
  --manifest-key-file=/etc/georoute/manifest.key
```

Expected result: exit code `0`. The output directory contains the profile and the manifest.

### Profile content

This profile has 3 `route =` lines, 21 `no-route =` lines and 632 bytes:

```text
# georoute target=ocserv schema=1 country=UZ group=uz-split expansion=0
route = 192.0.2.0/25
route = 198.51.100.0/24
route = 2001:db8:1::/48
no-route = 0.0.0.0/8
no-route = 10.0.0.0/8
no-route = 100.64.0.0/10
no-route = 127.0.0.0/8
no-route = 169.254.0.0/16
no-route = 172.16.0.0/12
no-route = 192.0.0.0/24
no-route = 192.0.2.128/26
no-route = 192.168.0.0/16
no-route = 198.18.0.0/15
no-route = 203.0.113.10/32
no-route = 224.0.0.0/4
no-route = 240.0.0.0/4
no-route = ::/128
no-route = ::1/128
no-route = 64:ff9b::/96
no-route = 100::/64
no-route = 2001:db8:ffff::10/128
no-route = fc00::/7
no-route = fe80::/10
no-route = ff00::/8
```

- `192.0.2.128/26` comes from `--ocserv-exclude-file`.
- `203.0.113.10/32` and `2001:db8:ffff::10/128` come from `--ocserv-mgmt-cidrs`.
- The other `no-route =` lines are the special-use blocks.

The SHA-256 digest of the 632 bytes, including the final LF, is:

```text
c3d06b0c894757138fcbba87c48c014139dbb7c28ff2c433b255eeecf327ab07
```

Calculate the digest of a stored copy:

```bash
sha256sum /var/lib/georoute/uz-split.conf
```

### Verify and install a profile

1. Copy the pair to a private directory:

   ```bash
   sudo install -d -m 0700 /var/lib/georoute-deploy
   sudo install -m 0600 /var/lib/georoute/uz-split.conf /var/lib/georoute-deploy/uz-split.conf
   sudo install -m 0600 /var/lib/georoute/uz-split.manifest /var/lib/georoute-deploy/uz-split.manifest
   ```

2. Verify the private copy:

   ```bash
   sudo georoute \
     --target=ocserv \
     --verify-manifest=/var/lib/georoute-deploy/uz-split.manifest \
     --verify-feed=/var/lib/georoute-deploy/uz-split.conf \
     --manifest-key-file=/etc/georoute/manifest.key
   ```

   Expected result: exit code `0`. If the exit code is not `0`, stop and keep the current group file.

3. Confirm that line 1 matches the expected target, country, group and expansion:

   ```bash
   sudo head -n 1 /var/lib/georoute-deploy/uz-split.conf | grep -qxF '# georoute target=ocserv schema=1 country=UZ group=uz-split expansion=0'
   ```

   Expected result: exit code `0`. If the metadata header does not match, stop and keep the current group file.

4. Copy the verified profile to the file system of the group file:

   ```bash
   sudo install -m 0644 /var/lib/georoute-deploy/uz-split.conf /etc/ocserv/.uz-split.new
   ```

5. Replace the group file atomically:

   ```bash
   sudo mv -T /etc/ocserv/.uz-split.new /etc/ocserv/config-per-group/uz-split
   ```

   Expected result: the next login of a group member uses the new routes.

Store the manifest outside `config-per-group`.

### Static options for a combined file

This static file contains one example option:

```text
dns = 192.0.2.53
```

The pipeline writes this line and then the verified profile to one group file.

## Exit codes

| Code | Meaning | Operator action |
|---:|---|---|
| `0` | The profile is published or the signature is valid | None |
| `1` | A runtime, invariant, limit, artifact or signature check failed | Keep the current group file and read stderr |
| `2` | A flag, variable or combination is not valid | Correct the configuration |

## Related documents

- [ADR-0005: Export ocserv split-tunnel routes as a signed render-only profile](../adr/0005-ocserv-split-tunnel-export-contract.md)
- [GoBGP feed Schema v2 reference](gobgp-feed-schema-v2.md)
- [Signed GoBGP manifests and CIDR set diffing](../manifest-and-diff.md)
- [Circuit breaker contract](../circuit-breaker.md)
- [Configuration and CLI reference](../configuration.md)
- [Glossary](../glossary.md)
