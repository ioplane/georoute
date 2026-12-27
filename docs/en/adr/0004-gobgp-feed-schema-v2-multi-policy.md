---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "proposed"
date: "2026-12-28"
doc_type: "adr"
template: "../templates/adr.md"
---

# ADR-0004: Publish policy groups in GoBGP feed Schema v2

This record is for maintainers and contributors who change `internal/gobgp`, `internal/manifest` or the `gobgp-feed` target. It records the decision to add a second feed schema with separate policy groups. After reading it, you can implement the schema and check each invariant.

- **Status:** Proposed
- **Date:** 2026-12-28

The [Schema v2 specification](../specs/gobgp-feed-schema-v2.md) defines every field, flag and validation rule. This record gives the reasons.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Accepted
    Proposed --> Rejected
    Accepted --> Superseded
    Accepted --> Deprecated
    Rejected --> [*]
    Superseded --> [*]
    Deprecated --> [*]
```

## Context

- Schema v1 has one `communities` list and one `next_hop` for all prefixes. See `Feed` in [gobgp.go](../../../internal/gobgp/gobgp.go).
- A consumer of Schema v1 cannot tell an access prefix from a cloud or CDN prefix.
- One `next_hop` address cannot serve both address families of a dual-stack feed.
- [multisource.go](../../../internal/app/multisource.go) collects policy groups at lines 308-325 only if the circuit breaker is enabled.
- [app.go](../../../internal/app/app.go) joins IPv4 and IPv6 covers at lines 618-632 and passes no policy to the renderer.
- `cover.Diff` compares address sets. A prefix that moves from `201` to `202` gives a zero difference for the total country cover.
- Existing consumers parse Schema v1 and verify its manifest. Their input must not change.

## Decision

The diagram shows the path from classified prefixes to a signed feed.

```mermaid
flowchart LR
    Merge["Classified prefixes S"] --> Subtract["Subtract exclude and block"]
    Subtract --> P201["201: access"]
    Subtract --> P202["202: cloud"]
    Subtract --> P203["203: cdn"]
    P201 --> Check{"Do all invariants hold?"}
    P202 --> Check
    P203 --> Check
    Check -->|"No"| Stop["Stop: publish nothing"]
    Check -->|"Yes"| Format{"--gobgp-format"}
    Format -->|"json"| JSON["One JSON object"]
    Format -->|"ndjson"| NDJSON["header, policy, trailer records"]
    JSON --> SignJSON["Sign with the v2-json domain"]
    NDJSON --> SignNDJSON["Sign with the v2-ndjson domain"]
```

The next diagram shows the two-pass merge pipeline, its independent oracle, the optional circuit breaker and the dispatch to one target such as `gobgp-feed`.

![Streaming merge pipeline of georoute](../../assets/streaming-merge-pipeline.svg)

### 1. Select the schema and the format explicitly

1. `--gobgp-schema-version` accepts `1` or `2`. The default is `1`.
2. `--gobgp-format` accepts `json` or `ndjson`. The default is `json`.
3. GeoRoute accepts `ndjson` only with Schema v2.
4. Schema v1 output stays bit-exact for the same input, flags and `SOURCE_DATE_EPOCH`.

### 2. Map providers to policy groups

Schema v2 uses the mapping of `PolicyForProvider` in [classify.go](../../../internal/provenance/classify.go), lines 92-105.

| Policy | Role | Provider types | Example community |
|---|---|---|---|
| `201` | `access` | `Unknown`, `ISP`, `Mobile`, `Enterprise`, `Education` and any other value | `64496:201` |
| `202` | `cloud` | `Cloud`, `Hosting` | `64496:202` |
| `203` | `cdn` | `CDN` | `64496:203` |
| `block` | None | `VPN` | None |

The operator configures the autonomous system number (ASN) of the communities at run time. `64496` is an RFC 5398 example value and not a default.

`block` is an exclusion and not a policy group:

- GeoRoute removes the `block` prefixes and the prefixes from `--gobgp-exclude-file` before it writes output.
- A feed never contains a group, community or prefix list for `block`.
- The feed reports only prefix counts, in `counts.blocked` and `counts.excluded`.
- `block` is not a blackhole signal. A blackhole or suppression record needs a new ADR.

VPN classification is one origin of `block`. `--exclude-provider-types`, proxy data and static exclusions also give this result in [merge.go](../../../internal/provenance/merge.go).

### 3. Set a next hop for each address family

`next_hops` is an object with the keys `ipv4` and `ipv6`. The top-level object contains the defaults. A policy group can override one or both keys.

| `family` | Required keys in top-level `next_hops` | Permitted keys in `policies[].next_hops` |
|---|---|---|
| `ipv4` | `ipv4` | `ipv4` |
| `ipv6` | `ipv6` | `ipv6` |
| `all` | `ipv4` and `ipv6` | `ipv4`, `ipv6` or both |

This top-level object is valid for the family `all`:

```json
{
  "ipv4": "192.0.2.1",
  "ipv6": "2001:db8::1"
}
```

- GeoRoute rejects an IPv4-mapped IPv6 address and an address with a zone ID.
- The address family of each value must match its key.
- The top-level object must contain every required key. `--gobgp-family` sets `family`.
- The override is optional. If it is present, it must contain at least one permitted key.
- An omitted override key inherits the top-level value. For example, `{"ipv4": "203.0.113.2"}` is valid for `all` and inherits `ipv6`.
- At both levels, a key for an unpublished family and the value `null` are forbidden.

### 4. Enforce the policy group invariants

All invariants compare address sets and not lists of CIDR prefixes. They apply separately to IPv4 and IPv6.

| Symbol | Address set |
|---|---|
| `S` | Selected target-country addresses before the final subtraction, including addresses with the `block` result |
| `P_i` | Published addresses of the group `i`, where `i` is `201`, `202` or `203` |
| `exclude` | Addresses from `--gobgp-exclude-file` |
| `block` | Addresses with the `block` result |

GeoRoute forms `S` separately for each published family, after conflict resolution and the optional intersection with the default-free zone (DFZ). `S` is the union of two sets of target-country addresses:

- Addresses with a policy that `--gobgp-policy-filter` selects. An empty filter selects all three policies.
- Addresses that conflict resolution or a static exclusion marks as `block`.

The inputs have this order of precedence:

1. The final subtraction of `--gobgp-exclude-file` runs after the merge. No source can override it.
2. Static exclusions, such as `--blocklist-sources` and `--exclude-special-use`, have rank 0 and maximum specificity in the merge. `operator_override` cannot override them.
3. `operator_override` has rank 10.
4. Provider and proxy `block` results have rank 15. They carve out routable allocations, and `operator_override` can override them.

The two subtraction counts come from different stages:

- `counts.blocked` is the number of prefixes in the minimal cover of `S ∩ block`. The merge stage must keep this cover before the final subtraction.
- `counts.excluded` is the number of prefixes in the minimal cover of `(S ∩ exclude) \ block` during the final subtraction.
- The second formula removes `block` first. Therefore, the two counts never include the same address.
- [merge.go](../../../internal/provenance/merge.go) emits only the policies `201`, `202` and `203` at lines 243-252. Issue #24 must expose the `block` cover.

| Invariant | Formula |
|---|---|
| Pairwise disjointness | `P_i ∩ P_j = ∅` for `i ≠ j` |
| Exclusion safety | `(⋃ P_i) ∩ (exclude ∪ block) = ∅` |
| Exact cover conservation | `⋃ P_i = S \ (exclude ∪ block)` |

GeoRoute checks the invariants before it writes output. If a check fails, GeoRoute publishes nothing. It never repairs a group.

Each group is a minimal CIDR cover. The union of the groups can contain adjacent prefixes from different groups. GeoRoute does not merge them.

`policy_churn` counts the addresses that both covers publish under different policies. It can be greater than zero when the total country cover does not change.

Churn reporting and circuit breaker blocking are separate functions. For Schema v2, `internal/app` keeps policy groups in memory whether `--circuit-breaker` is enabled or not. The group-aware comparison extends `cover.Diff`.

| Mode | Previous cover | Result |
|---|---|---|
| Circuit breaker enabled, consistent baselines exist | Pairwise-disjoint committed baselines of each policy in `--circuit-breaker-state-dir` | GeoRoute reports `policy_churn`. The existing thresholds of each policy decide whether to block publication |
| Circuit breaker enabled, partial or overlapping baselines | Mixed generations or stale baseline retained after an empty-group `--circuit-breaker-override` | `policy_churn` is absent and GeoRoute logs the reason. Per-policy breaker checks still run |
| Circuit breaker enabled, no baseline | None | `policy_churn` is absent. `cold-start=seed` or `--circuit-breaker-override` publishes and seeds non-empty baselines; default `fail` blocks |
| Circuit breaker disabled | None | GeoRoute publishes the feed. `policy_churn` is absent |
| Offline comparison of two Schema v2 feeds | The feed in `--diff-prev` | GeoRoute reports `policy_churn` without a state directory |

- GeoRoute updates non-empty baselines sequentially only after successful publication.
- A previous circuit-breaker snapshot is consistent for `policy_churn` only if the loaded per-policy baselines are pairwise disjoint (`B_i ∩ B_j = ∅` for `i ≠ j`) and match a single published cycle. If sequential writes were interrupted or an empty-group `--circuit-breaker-override` retained a prior non-empty baseline, GeoRoute omits `policy_churn` instead of reporting false migration.
- An absent value means that no trusted single-cycle previous cover exists. GeoRoute must not report `0` in this case.
- GeoRoute writes `policy_churn` as a decimal string to the structured log and to the offline comparison JSON. It is never a feed field.
- `--diff-prev` and `--diff-next` currently read only CIDR lists. Issue #24 must add Schema v2 feed input.

### 5. Separate the signature domains

Schema v2 keeps the RFC 8785 JSON Canonicalization Scheme (JCS), HKDF-SHA-256, HMAC-SHA-256 and the three manifest fields. Each format has its own HKDF `info` string.

| Feed | Signed bytes | HKDF `info` |
|---|---|---|
| Schema v1 JSON | JCS form of the object | `georoute-gobgp-manifest-v1` |
| Schema v2 JSON | JCS form of the object | `georoute-gobgp-manifest-v2-json` |
| Schema v2 NDJSON | JCS form of each record, each followed by LF | `georoute-gobgp-manifest-v2-ndjson` |

- The verifier takes the expected version and format from its own configuration. It never takes them from the feed.
- A manifest of one domain fails verification in the other two domains.
- JSON integers stay in the safe range `[-2^53+1, 2^53-1]`.
- The verifier keeps the double read of the manifest.

The publisher keeps the publication sequence of `commitPair` in [artifacts.go](../../../internal/app/artifacts.go), lines 896-937. No single operation replaces both files:

1. The publisher keeps hard-link snapshots of both previous files.
2. An atomic `rename` replaces the feed.
3. A second atomic `rename` replaces the manifest. This rename is the publication commit point.
4. The publisher verifies both published files and removes the snapshots.

These rules apply to a failure:

- If a check between the renames or the manifest rename fails, the publisher restores the previous feed.
- If verification after the manifest rename fails, the publisher restores the previous manifest and then the previous feed.
- Between the renames, or after a crash before rollback, a consumer can read the new feed with the old manifest.
- The SHA-256 and HMAC checks and the double read reject a mismatched pair. The consumer keeps its current routes and retries in the next poll cycle.

A shortened NDJSON stream shows the record order. The [specification](../specs/gobgp-feed-schema-v2.md) contains complete feeds.

```ndjson
{"country":"UZ","family":"ipv4","generated_at_utc":"2026-12-28T00:00:00Z","local_pref":200,"next_hops":{"ipv4":"192.0.2.1"},"policies":["202"],"record":"header","schema_version":2}
{"communities":["64496:202"],"counts":{"ipv4":1,"ipv6":0},"ipv4_prefixes":["198.51.100.0/24"],"ipv6_prefixes":[],"policy":"202","record":"policy","role":"cloud","sha256":"9e6315b575452645a6015715848fb021d608cf0175b569c923b5ad3145d241dc"}
{"counts":{"blocked":{"ipv4":0,"ipv6":0},"excluded":{"ipv4":1,"ipv6":0},"ipv4":1,"ipv6":0},"policy_records":1,"record":"trailer","sha256":"5565d505c4a3332794d851ea7f95f7e9d35603284af9398f38cddd4552caae3f"}
```

### Invariant model

This SMT-LIB model states the invariants in the logic `QF_BV` for the Z3 solver. It describes one arbitrary address. `in_s` and `in_e` are free, so they represent any source set and any exclusion set. The model does not depend on the address width and applies to both families.

```lisp
(set-logic QF_BV)
(declare-const in_s Bool)              ; the address is in S
(declare-const in_e Bool)              ; the address is in exclude
(declare-const tag (_ BitVec 2))       ; 00=201, 01=202, 10=203, 11=block
(declare-const next_tag (_ BitVec 2))  ; result in the next cycle

(define-fun blocked ((t (_ BitVec 2))) Bool (= t #b11))
(define-fun in_group ((t (_ BitVec 2)) (p (_ BitVec 2))) Bool
  (and in_s (not in_e) (not (blocked t)) (= t p)))
(define-fun published ((t (_ BitVec 2))) Bool
  (or (in_group t #b00) (in_group t #b01) (in_group t #b10)))

; 1. Pairwise disjointness. Expected: unsat
(push 1)
(assert (or (and (in_group tag #b00) (in_group tag #b01))
            (and (in_group tag #b00) (in_group tag #b10))
            (and (in_group tag #b01) (in_group tag #b10))))
(check-sat)
(pop 1)

; 2. Exclusion safety. Expected: unsat
(push 1)
(assert (and (published tag) (or in_e (blocked tag))))
(check-sat)
(pop 1)

; 3. Exact cover conservation. Expected: unsat
(push 1)
(assert (distinct (published tag) (and in_s (not (or in_e (blocked tag))))))
(check-sat)
(pop 1)

; 4. Policy migration with an unchanged cover exists. Expected: sat
(push 1)
(assert (and (published tag) (published next_tag) (distinct tag next_tag)))
(check-sat)
(pop 1)
```

Z3 5.5.0 (64-bit) gives this output for the model:

```text
unsat
unsat
unsat
sat
```

- The first three queries negate an invariant. The result `unsat` means that no counterexample exists.
- The fourth query asks for a policy migration that keeps the address published. The result `sat` means that a total cover comparison is not sufficient.
- Z3 5.5.0 verified the model with the output `unsat`, `unsat`, `unsat`, `sat`.
- This record stays `proposed` until issue #24 delivers the Go implementation and its known-answer tests.
- The model covers the decision rule and not the Go code. The implementation needs its own boundary oracle and tests.

## Consequences

- **Easier:** a consumer applies a separate community and next hop to each policy group.
- **Easier:** a consumer of NDJSON can parse one policy group at a time.
- **Harder:** a consumer must stage all records until the signature of the whole stream is valid.
- **Harder:** the largest policy group sets the lower limit for parser memory. The signed feed limit stays 32 MiB.
- **Harder:** GeoRoute keeps policy groups in memory for each Schema v2 cycle, even without the circuit breaker.
- **Maintenance:** maintainers support two schemas, two formats and three signature domains.
- **Maintenance:** each domain needs a known-answer test against an independent implementation and a cross-domain rejection test.
- **Upgrade path:** a consumer changes its expected version and format before the publisher changes its flags. The [migration guide](../specs/gobgp-feed-schema-v2.md#migrate-from-schema-v1) lists the steps.
- **Unchanged limit:** a manifest proves integrity and origin, but not freshness. A consumer must check `generated_at_utc` against its own limit.

## Alternatives

| Alternative | Reason not chosen |
|---|---|
| Write one Schema v1 file for each policy | Each file has its own rename, so a consumer can read groups from different cycles |
| Add policy fields to Schema v1 | A v1 consumer that ignores unknown fields continues to apply one community to all prefixes |
| Publish only Protobuf | RFC 8785 canonicalizes only JSON, so Protobuf needs a second signature path and a new consumer parser |
| Detect the schema from the feed content | An attacker with an old signed v1 pair could select the weaker contract |

## Evidence

- [gobgp.go](../../../internal/gobgp/gobgp.go) defines the Schema v1 fields and the next-hop checks.
- [classify.go](../../../internal/provenance/classify.go) defines `PolicyForProvider`.
- [merge.go](../../../internal/provenance/merge.go) resolves `block` and verifies the policy covers.
- [app.go](../../../internal/app/app.go) and [multisource.go](../../../internal/app/multisource.go) tie policy groups to the circuit breaker flag.
- [diff.go](../../../internal/cover/diff.go) compares address sets without policies.
- [manifest.go](../../../internal/manifest/manifest.go) implements JCS, HKDF, HMAC and the double read.
- [artifacts.go](../../../internal/app/artifacts.go) implements the pair publication, the rollback and the offline comparison.
- [circuit_breaker.go](../../../internal/app/circuit_breaker.go) skips the baselines at line 118 if the circuit breaker is disabled.
- [Invariant model](#invariant-model) contains the solver input and the Z3 5.5.0 output.
- [Circuit breaker contract](../circuit-breaker.md) defines the policy keys and the baselines.
