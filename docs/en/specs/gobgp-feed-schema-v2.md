---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# GoBGP feed Schema v2 reference

This reference is for developers who write or read GoBGP feeds and for operators who configure them. It defines every field, flag and validation rule of Schema v2 in JSON and NDJSON. Use it to implement a publisher or a consumer that accepts the same feeds.

> **Availability:** This contract precedes its implementation. A `georoute` binary without `--gobgp-schema-version` rejects the Schema v2 commands in this document. Check `georoute --help` before you use them.

[ADR-0004](../adr/0004-gobgp-feed-schema-v2-multi-policy.md) gives the reasons for this contract. The words `must`, `must not` and `can` are normative.

## Feed structure

The JSON format contains one object. The NDJSON format contains the same data as a sequence of records.

```mermaid
flowchart TD
    Feed["Schema v2 feed"] --> JSON["JSON: one object"]
    Feed --> NDJSON["NDJSON: one record on each line"]
    JSON --> Top["Top-level fields"]
    JSON --> Groups["policies array: 201, 202, 203"]
    NDJSON --> Header["1 header record"]
    Header --> Policy["1 policy record for each selected policy"]
    Policy --> Trailer["1 trailer record"]
```

## Policy groups

| `policy` | `role` | Provider types |
|---|---|---|
| `201` | `access` | `unknown`, `isp`, `mobile`, `enterprise`, `education` and any other value |
| `202` | `cloud` | `cloud`, `hosting` |
| `203` | `cdn` | `cdn` |

- The provider mapping applies only with `--policy-by-provider`. A prefix without a classification has the policy `201`.
- A feed contains one group for each policy that `--gobgp-policy-filter` selects. An empty filter selects all three policies.
- A selected policy without prefixes stays in the feed with empty arrays. The consumer then withdraws the old routes of that policy.
- A feed is the complete desired state. If a policy is absent from `policies`, the consumer must withdraw all routes of that policy.
- Groups appear in ascending order of `policy`.

### Block semantics

`block` is an exclusion. GeoRoute must remove the `block` prefixes and the prefixes from `--gobgp-exclude-file` before it writes output.

- A feed must not contain the value `block` in `policy`, `role`, `policies` or `communities`.
- `counts.blocked` and `counts.excluded` report the subtraction without the prefixes.
- A consumer must not derive a blackhole route from these counts.

These inputs give the `block` result:

- The provider type `vpn` with `--policy-by-provider`.
- A provider type in `--exclude-provider-types`.
- Proxy data and `block` records of a source.
- Static exclusions, for example `--blocklist-sources` and `--exclude-special-use`.

### Selected set S

`S` is the set of selected addresses before the final subtraction. GeoRoute calculates `S` separately for each address family that `--gobgp-family` selects. The calculation follows multi-source conflict resolution and the optional intersection with the default-free zone (DFZ).

`S` is the union of two sets of target-country addresses:

- Addresses with a policy that `--gobgp-policy-filter` selects. An empty filter selects all three policies.
- Addresses that conflict resolution or a static exclusion marks as `block`. The policy filter does not remove them.

An address is a target-country address if a routable record of the target country covers it.

### Exclusion precedence

A lower order number takes precedence.

| Order | Input | Stage and rank | Can `operator_override` override it? |
|---:|---|---|---|
| 1 | `--gobgp-exclude-file` | Final subtraction after the merge | No |
| 2 | Static exclusions, for example `--blocklist-sources` and `--exclude-special-use` | Merge, rank 0 and maximum specificity | No |
| 3 | `operator_override` | Merge, rank 10 | Not applicable |
| 4 | Provider and proxy `block` results | Merge, rank 15 | Yes |
| 5 | Other sources | Merge, rank 20 and higher | Yes |

Provider and proxy `block` results carve out routable allocations of the sources in order 5.

## JSON fields

The feed is one JSON object. Every field is required unless the table states otherwise.

| Field | Type | Constraint |
|---|---|---|
| `schema_version` | Integer | Exactly `2` |
| `generated_at_utc` | String | RFC 3339 UTC time with whole seconds and the suffix `Z` |
| `country` | String | Two uppercase ASCII letters |
| `family` | String | `all`, `ipv4` or `ipv6` |
| `local_pref` | Integer | From `0` to `4294967295` |
| `next_hops` | Object | Default next hops with every key that `family` requires. See [Next hops](#next-hops) |
| `policies` | Array of objects | From 1 to 3 policy groups in ascending order without duplicates |
| `counts` | Object | Totals. See [Counts](#counts) |
| `sha256` | String | Feed digest. See [Digests](#digests) |

### Policy group fields

| Field | Type | Constraint |
|---|---|---|
| `policy` | String | `201`, `202` or `203` |
| `role` | String | The value for this `policy` in [Policy groups](#policy-groups) |
| `communities` | Array of strings | Exactly one standard community, `<ASN>:<policy>` |
| `next_hops` | Object | Optional override with at least one key that `family` permits. See [Next hops](#next-hops) |
| `ipv4_prefixes` | Array of strings | Sorted minimal CIDR cover. Empty if there are no prefixes |
| `ipv6_prefixes` | Array of strings | Sorted minimal CIDR cover. Empty if there are no prefixes |
| `counts` | Object | `ipv4` and `ipv6`, equal to the array lengths |
| `sha256` | String | Group digest. See [Digests](#digests) |

The `<ASN>` value comes from `--gobgp-community-asn`. The examples use `64496:201`, `64496:202` and `64496:203` from the RFC 5398 range.

### Next hops

| Key | Value |
|---|---|
| `ipv4` | IPv4 address |
| `ipv6` | IPv6 address without a zone ID, not IPv4-mapped |

The top-level object and the policy group override have different key rules:

| `family` | Required keys in top-level `next_hops` | Permitted keys in `policies[].next_hops` |
|---|---|---|
| `ipv4` | `ipv4` | `ipv4` |
| `ipv6` | `ipv6` | `ipv6` |
| `all` | `ipv4` and `ipv6` | `ipv4`, `ipv6` or both |

- The top-level object must contain every required key.
- The override is optional. If it is present, it must contain at least one permitted key.
- An omitted override key inherits the top-level value. For example, `{"ipv4": "203.0.113.2"}` is valid for `all` and inherits `next_hops.ipv6`.
- At both levels, a key for an unpublished family and the value `null` are forbidden.
- An unspecified or multicast address is not valid.

### Counts

| Field | Meaning |
|---|---|
| `counts.ipv4`, `counts.ipv6` | Sum of published prefixes across all policy groups |
| `counts.excluded.ipv4`, `counts.excluded.ipv6` | Prefixes in the minimal cover of `(S ∩ exclude) \ block` |
| `counts.blocked.ipv4`, `counts.blocked.ipv6` | Prefixes in the minimal cover of `S ∩ block` |

[Selected set S](#selected-set-s) defines `S`. GeoRoute calculates the two subtraction counts at different stages:

1. The merge stage keeps the minimal cover of `S ∩ block` before the final subtraction. This cover gives `counts.blocked`.
2. The final subtraction of `--gobgp-exclude-file` gives the minimal cover of `(S ∩ exclude) \ block`. This cover gives `counts.excluded`.

The second formula removes `block` first. Therefore, the two counts never include the same address. They are informational because the feed does not contain `S`. A consumer cannot recalculate them.

> **Implementation status:** [merge.go](../../../internal/provenance/merge.go) emits only the policies `201`, `202` and `203` at lines 243-252. Issue #24 must expose the `block` cover from the merge stage.

### Digests

All digests are SHA-256 values of 64 lowercase hexadecimal characters. LF is the byte `0x0A`.

| Field | Input bytes |
|---|---|
| Group `sha256` | IPv4 prefixes, then IPv6 prefixes, joined with LF, without a final LF |
| Top-level JSON `sha256` | Lines `<policy> <prefix>` in group order, IPv4 before IPv6, joined with LF, without a final LF |
| NDJSON trailer `sha256` | All bytes of the preceding records, including the LF after each record |

These digests detect accidental corruption. Only the signed manifest authenticates a feed.

## NDJSON records

The field `record` identifies the record type. A stream contains exactly one `header`, then the `policy` records, then exactly one `trailer`.

### Header record

| Field | Type | Constraint |
|---|---|---|
| `record` | String | `header` |
| `schema_version` | Integer | Exactly `2` |
| `generated_at_utc`, `country`, `family`, `local_pref`, `next_hops` | As in JSON | As in [JSON fields](#json-fields) |
| `policies` | Array of strings | Policies of the following records in ascending order without duplicates |

### Policy record

| Field | Type | Constraint |
|---|---|---|
| `record` | String | `policy` |
| All policy group fields | As in JSON | As in [Policy group fields](#policy-group-fields) |

The `policy` values must equal the header `policies` array in the same order.

### Trailer record

| Field | Type | Constraint |
|---|---|---|
| `record` | String | `trailer` |
| `policy_records` | Integer | Number of `policy` records |
| `counts` | Object | As in [Counts](#counts) |
| `sha256` | String | Stream digest. See [Digests](#digests) |

### Framing

- Each record must be one RFC 8785 JSON Canonicalization Scheme (JCS) object followed by one LF.
- The last byte of the stream must be the LF after the trailer.
- A byte order mark, CR, an empty line and any byte after the trailer are not valid.
- A consumer must reject a record if its bytes differ from the canonical form.

## Flags and environment variables

A CLI flag takes precedence over its environment variable. An empty variable selects the default.

### New flags

| Flag | Environment variable | Default | Constraint | Purpose |
|---|---|---|---|---|
| `--gobgp-schema-version` | `GEOROUTE_GOBGP_SCHEMA_VERSION` | `1` | `1` or `2` | Selects the feed schema |
| `--gobgp-format` | `GEOROUTE_GOBGP_FORMAT` | `json` | `json`, or `ndjson` with Schema v2 | Selects the feed format |
| `--gobgp-community-asn` | `GEOROUTE_GOBGP_COMMUNITY_ASN` | `""` | From `1` to `65534`. Required for Schema v2 | Sets the operator ASN in each community |
| `--gobgp-next-hop-v4` | `GEOROUTE_GOBGP_NEXT_HOP_V4` | `""` | Required for the families `all` and `ipv4` | Sets `next_hops.ipv4` |
| `--gobgp-next-hop-v6` | `GEOROUTE_GOBGP_NEXT_HOP_V6` | `""` | Required for the families `all` and `ipv6` | Sets `next_hops.ipv6` |
| `--gobgp-policy-next-hops` | `GEOROUTE_GOBGP_POLICY_NEXT_HOPS` | `""` | Comma-separated `<policy>=<address>` items | Overrides next hops for a policy group |

- A standard community has 16 bits for the ASN. GeoRoute rejects a 32-bit ASN.
- The address family of each `--gobgp-policy-next-hops` item selects the key. One policy can have one item for each family.

### Existing flags in Schema v2

| Flag | Environment variable | Rule in Schema v2 |
|---|---|---|
| `--gobgp-local-pref` | `GEOROUTE_GOBGP_LOCAL_PREF` | Required. Sets `local_pref` |
| `--gobgp-family` | `GEOROUTE_GOBGP_FAMILY` | Sets `family` and the required next hops |
| `--gobgp-exclude-file` | `GEOROUTE_GOBGP_EXCLUDE_FILE` | Required. Supplies the `exclude` set |
| `--gobgp-policy-filter` | `GEOROUTE_GOBGP_POLICY_FILTER` | Selects the policy groups |
| `--policy-by-provider` | `GEOROUTE_POLICY_BY_PROVIDER` | Enables the provider mapping |
| `--gobgp-community` | `GEOROUTE_GOBGP_COMMUNITY` | Not valid. Use `--gobgp-community-asn` |
| `--gobgp-next-hop` | `GEOROUTE_GOBGP_NEXT_HOP` | Not valid. Use the flags for each family |
| `--verify-manifest`, `--verify-feed` | `GEOROUTE_VERIFY_MANIFEST`, `GEOROUTE_VERIFY_FEED` | Use the schema version and format flags to select the signature domain |

Schema v1 rejects `--gobgp-format=ndjson` and the new community and next-hop flags.

## Signature

The manifest keeps the three fields `sha256`, `salt` and `hmacSha256`. The [manifest reference](../manifest-and-diff.md) defines them.

| Format | Signed payload | HKDF `info` |
|---|---|---|
| Schema v1 JSON | JCS form of the object | `georoute-gobgp-manifest-v1` |
| Schema v2 JSON | JCS form of the object, without the final LF of the file | `georoute-gobgp-manifest-v2-json` |
| Schema v2 NDJSON | The canonical stream with every LF | `georoute-gobgp-manifest-v2-ndjson` |

1. The publisher calculates the SHA-256 digest of the signed payload.
2. The publisher generates a random salt of 16 bytes.
3. HKDF-SHA-256 derives a 32-byte key from the master key, the salt and the `info` string.
4. HMAC-SHA-256 with the derived key authenticates the 32-byte digest.
5. The publisher writes the pair in the order of [Pair publication](#pair-publication).

A manifest gives no protection against the replay of an old valid pair.

### Pair publication

Each file has its own atomic `rename`. No single operation replaces both files.

1. The publisher keeps hard-link snapshots of both previous files.
2. The publisher renames the staged feed.
3. The publisher renames the staged manifest. This rename is the publication commit point.
4. The publisher verifies both published files and removes the snapshots.

| Failure | Result |
|---|---|
| A check between the renames or the manifest rename fails | The publisher restores the previous feed |
| Verification after the manifest rename fails | The publisher restores the previous manifest and then the previous feed |
| The host crashes between the renames | No rollback occurs. The new feed stays with the old manifest until the next successful publication |

Between the renames, or after such a crash, a consumer can read the new feed with the old manifest. [Consumer verification](#consumer-verification) rejects this mismatched pair.

## Validation rules

The publisher and the consumer must stop at the first violation. They must not repair input or use a part of it.

| Rule | Publisher | Consumer |
|---|---|---|
| JSON has no duplicate keys, floating-point numbers or invalid UTF-8 | Yes | Yes |
| Integers are in the range `[-2^53+1, 2^53-1]` and in the field range | Yes | Yes |
| No unknown field exists, and every required field exists | Yes | Yes |
| Every prefix is canonical, matches its array family and is not `/0` or IPv4-mapped | Yes | Yes |
| Every array is a sorted minimal cover without duplicates | Yes | Yes |
| Policy groups are pairwise disjoint in each address family | Yes | Yes |
| Published prefixes do not overlap `exclude` or `block` | Yes | No, the feed does not contain these sets |
| Published prefixes equal `S \ (exclude ∪ block)` | Yes | No, the feed does not contain `S` |
| The feed contains at least one prefix | Yes | Yes |
| Counts and digests match the content | Yes | Yes, except `excluded` and `blocked` |
| `family` matches the next hops and prefix arrays | Yes | Yes |
| The feed is not larger than 32 MiB and the manifest is not larger than 4 KiB | Yes | Yes |

## Policy churn

`policy_churn` is the number of addresses that the previous and next covers both publish under different policies. GeoRoute reports it as a decimal string because an IPv6 count can exceed the safe integer range.

| Previous policy | Next policy | Total cover difference | `policy_churn` |
|---|---|---|---|
| `198.51.100.0/24` in `201` | `198.51.100.0/24` in `202` | `0` | `256` |
| `198.51.100.0/24` in `202` | `198.51.100.0/24` in `202` | `0` | `0` |

### Baseline lifecycle

Churn reporting and [circuit breaker](../circuit-breaker.md) blocking are separate functions. GeoRoute keeps policy groups in memory for Schema v2 whether `--circuit-breaker` is enabled or not.

| Mode | Previous cover | `policy_churn` | Publication |
|---|---|---|---|
| Circuit breaker enabled, consistent baselines exist | Pairwise-disjoint committed baselines of each policy in `--circuit-breaker-state-dir` | Reported | The existing thresholds of each policy decide whether to block it |
| Circuit breaker enabled, partial or overlapping baselines | Mixed generations or stale baseline retained after an empty-group `--circuit-breaker-override` | Absent | Per-policy breaker checks still run; GeoRoute logs why `policy_churn` is omitted |
| Circuit breaker enabled, no baseline, `--circuit-breaker-cold-start=seed` | None | Absent | GeoRoute publishes the feed and then writes the first non-empty baselines |
| Circuit breaker enabled, no baseline, `--circuit-breaker-cold-start=fail` | None | Absent | The `cold_start` rule blocks it by default. `--circuit-breaker-override` publishes and seeds non-empty baselines |
| Circuit breaker disabled | None. GeoRoute does not read or write baselines | Absent | GeoRoute publishes the feed |
| Offline comparison of two Schema v2 feeds | The feed in `--diff-prev` | Reported | Not applicable. No state directory is necessary |

- GeoRoute updates non-empty baselines sequentially only after successful publication.
- GeoRoute computes `policy_churn` from circuit-breaker baselines only when the loaded per-policy covers are pairwise disjoint (`B_i ∩ B_j = ∅` for `i ≠ j`) and belong to one published cycle.
- If sequential baseline writes stopped partway or an empty-group `--circuit-breaker-override` retained an older non-empty baseline, the saved files can overlap or mix cycles. GeoRoute must omit `policy_churn` in this case instead of reporting false migration.
- An absent value means that no trusted single-cycle previous cover exists. GeoRoute must not report `0` in this case.

### Output locations

| Output | Form |
|---|---|
| Structured log | Field `policy_churn` with a decimal string |
| JSON of the offline comparison | Field `policy_churn` with a decimal string |
| Feed | Never contains this field |

The offline comparison uses `--diff-prev` and `--diff-next`.

> **Implementation status:** `--diff-prev` and `--diff-next` currently read only CIDR lists. Issue #24 must add Schema v2 feed input.

## Consumer verification

The consumer must take the expected schema version and format from its own configuration. It must not select them from the feed content.

```mermaid
sequenceDiagram
    participant C as Consumer
    participant M as Manifest file
    participant F as Feed file
    participant G as GoBGP
    C->>M: Read manifest A, up to 4 KiB
    C->>F: Read feed, up to 32 MiB
    C->>C: Canonicalize and calculate SHA-256
    C->>C: Verify HMAC with the configured domain
    C->>M: Read manifest B
    C->>C: Compare A and B byte for byte
    C->>C: Check schema, groups, counts and digests
    C->>C: Check country and age of generated_at_utc
    alt A check fails
        C->>C: Discard the feed and keep the current routes
    else All checks pass
        C->>G: Apply all policy groups
    end
```

The next diagram shows the trust zones of `georoute`, with the feed digest, signed manifest, atomic file replacement and feed rollback in Zone 2.

![Trust boundaries of georoute](../../assets/threat-model-boundaries.svg)

The consumer verifies a pair in these steps:

1. Read the manifest.
2. Read the feed into private staging storage.
3. Calculate the signed payload for the configured format.
4. Compare its digest with the manifest `sha256`.
5. Derive the key with the configured `info` string.
6. Compare the HMAC in constant time.
7. Read the manifest again. If its bytes changed, discard the feed.
8. Apply the [validation rules](#validation-rules).
9. Compare `country` with the configured country.
10. If `generated_at_utc` is older than the configured limit or older than the last applied feed, discard the feed.
11. Apply all policy groups as one update.

If a check fails, the consumer must keep its current routes and retry in the next poll cycle. This rule covers a mismatched pair from an incomplete [pair publication](#pair-publication):

- The SHA-256 and HMAC checks reject a new feed with an old manifest.
- The second manifest read detects a manifest change during verification.

A consumer can parse NDJSON one record at a time. It must not change a route before step 11.

`SOURCE_DATE_EPOCH` fixes `generated_at_utc`. Do not set it for a production publisher, because step 10 then rejects each feed after the age limit.

## Examples

### Render a feed

This command renders and signs an NDJSON feed for both address families:

```bash
sudo georoute \
  --country=UZ \
  --source=multi \
  --sources=rir,iplocate \
  --policy-by-provider \
  --target=gobgp-feed \
  --mode=render \
  --gobgp-schema-version=2 \
  --gobgp-format=ndjson \
  --gobgp-community-asn=64496 \
  --gobgp-local-pref=200 \
  --gobgp-next-hop-v4=203.0.113.1 \
  --gobgp-next-hop-v6=2001:db8:ffff::1 \
  --gobgp-policy-next-hops=202=203.0.113.2 \
  --gobgp-exclude-file=/etc/georoute/protected.txt \
  --target-output=/var/lib/georoute/uz-feed.ndjson \
  --manifest-out=/var/lib/georoute/uz-feed.manifest \
  --manifest-key-file=/etc/georoute/manifest.key
```

Expected result: exit code `0`. The output directory contains the feed and the manifest.

### Verify a feed

```bash
sudo georoute \
  --verify-manifest=/var/lib/georoute/uz-feed.manifest \
  --verify-feed=/var/lib/georoute/uz-feed.ndjson \
  --gobgp-schema-version=2 \
  --gobgp-format=ndjson \
  --manifest-key-file=/etc/georoute/manifest.key
```

Expected result: exit code `0`. The same command with `--gobgp-format=json` must give exit code `1`.

### JSON feed

This example has line breaks for reading. A publisher writes the JCS form and one final LF. All digests in the JSON and NDJSON examples are real SHA-256 values of the example content.

In this example, `exclude` removed `192.0.2.128/26`, and `block` removed `192.0.2.192/26`.

```json
{
  "country": "UZ",
  "counts": {
    "blocked": {"ipv4": 1, "ipv6": 0},
    "excluded": {"ipv4": 1, "ipv6": 0},
    "ipv4": 3,
    "ipv6": 2
  },
  "family": "all",
  "generated_at_utc": "2026-12-28T00:00:00Z",
  "local_pref": 200,
  "next_hops": {
    "ipv4": "203.0.113.1",
    "ipv6": "2001:db8:ffff::1"
  },
  "policies": [
    {
      "communities": ["64496:201"],
      "counts": {"ipv4": 1, "ipv6": 1},
      "ipv4_prefixes": ["192.0.2.0/25"],
      "ipv6_prefixes": ["2001:db8:1::/48"],
      "policy": "201",
      "role": "access",
      "sha256": "c7d2fc5f0be43b6e92a2b7a4fec125ad1d232382f0f1868ebf6405fb39dfc893"
    },
    {
      "communities": ["64496:202"],
      "counts": {"ipv4": 1, "ipv6": 1},
      "ipv4_prefixes": ["198.51.100.0/24"],
      "ipv6_prefixes": ["2001:db8:2::/48"],
      "next_hops": {"ipv4": "203.0.113.2"},
      "policy": "202",
      "role": "cloud",
      "sha256": "f636f4404de1477fdda46aadf40c2f979c735130acf48b1b7222889d688d21fa"
    },
    {
      "communities": ["64496:203"],
      "counts": {"ipv4": 1, "ipv6": 0},
      "ipv4_prefixes": ["203.0.113.128/25"],
      "ipv6_prefixes": [],
      "policy": "203",
      "role": "cdn",
      "sha256": "5e9c22f3c2b0e13e1174c7dec292bfdf82b93b752d87ccf5e242feca757e7d81"
    }
  ],
  "schema_version": 2,
  "sha256": "41eae3d23d271323d849176dfc2ca2296639a2e23734ad8b87c1c8030d5816b5"
}
```

### NDJSON feed

This stream contains the same data. Each line is one record in JCS key order.

```ndjson
{"country":"UZ","family":"all","generated_at_utc":"2026-12-28T00:00:00Z","local_pref":200,"next_hops":{"ipv4":"203.0.113.1","ipv6":"2001:db8:ffff::1"},"policies":["201","202","203"],"record":"header","schema_version":2}
{"communities":["64496:201"],"counts":{"ipv4":1,"ipv6":1},"ipv4_prefixes":["192.0.2.0/25"],"ipv6_prefixes":["2001:db8:1::/48"],"policy":"201","record":"policy","role":"access","sha256":"c7d2fc5f0be43b6e92a2b7a4fec125ad1d232382f0f1868ebf6405fb39dfc893"}
{"communities":["64496:202"],"counts":{"ipv4":1,"ipv6":1},"ipv4_prefixes":["198.51.100.0/24"],"ipv6_prefixes":["2001:db8:2::/48"],"next_hops":{"ipv4":"203.0.113.2"},"policy":"202","record":"policy","role":"cloud","sha256":"f636f4404de1477fdda46aadf40c2f979c735130acf48b1b7222889d688d21fa"}
{"communities":["64496:203"],"counts":{"ipv4":1,"ipv6":0},"ipv4_prefixes":["203.0.113.128/25"],"ipv6_prefixes":[],"policy":"203","record":"policy","role":"cdn","sha256":"5e9c22f3c2b0e13e1174c7dec292bfdf82b93b752d87ccf5e242feca757e7d81"}
{"counts":{"blocked":{"ipv4":1,"ipv6":0},"excluded":{"ipv4":1,"ipv6":0},"ipv4":3,"ipv6":2},"policy_records":3,"record":"trailer","sha256":"a0f3df0457526e851afd08eacab215971d4f46d1ddf5449a54cb9d1db2263cb9"}
```

## Exit codes

| Code | Meaning | Operator action |
|---:|---|---|
| `0` | The feed is published or the signature is valid | None |
| `1` | A runtime, invariant, artifact or signature check failed | Keep the current routes and read stderr |
| `2` | A flag, variable or combination is not valid | Correct the configuration |

## Migrate from Schema v1

| Schema v1 | Schema v2 |
|---|---|
| `communities` for all prefixes | `policies[].communities` |
| `next_hop` | `next_hops.ipv4` and `next_hops.ipv6` |
| Top-level `ipv4_prefixes`, `ipv6_prefixes` | The same fields in each policy group |
| `counts` | `counts` with `excluded` and `blocked` |
| `sha256` over prefixes | `sha256` over lines with policy and prefix |
| `--gobgp-community` | `--gobgp-community-asn` |
| `--gobgp-next-hop` | `--gobgp-next-hop-v4`, `--gobgp-next-hop-v6` |

> **Warning:** Do not write a Schema v2 feed to a path that a Schema v1 consumer reads. The consumer rejects the feed and stops updating its routes.

1. Update the consumer to a version that supports Schema v2.
2. Keep the Schema v1 publisher active.
3. Start a second publisher with Schema v2 and separate feed and manifest paths.
4. Verify the Schema v2 pair with the [verification command](#verify-a-feed).

   Expected result: exit code `0`.

5. Compare the union of the Schema v2 groups with the Schema v1 prefixes from the same input data. Compare address sets, because the CIDR partition can differ.

   Expected result: both address sets are equal if both publishers use the same policy filter and exclusions.

6. Configure the consumer for version `2`, the selected format and the new paths.
7. Check the routes and communities of each policy group in GoBGP.
8. Stop the Schema v1 publisher.

To roll back before step 8, configure the consumer for version `1` and the old paths.

## Related documents

- [ADR-0004: Publish policy groups in GoBGP feed Schema v2](../adr/0004-gobgp-feed-schema-v2-multi-policy.md)
- [Signed GoBGP manifests and CIDR set diffing](../manifest-and-diff.md)
- [Circuit breaker contract](../circuit-breaker.md)
- [Data sources and provider policies](../data-sources.md)
- [Configuration and CLI reference](../configuration.md)
- [Glossary](../glossary.md)
