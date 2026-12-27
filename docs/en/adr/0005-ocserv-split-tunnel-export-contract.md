---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "proposed"
date: "2026-12-28"
doc_type: "adr"
template: "../templates/adr.md"
---

# ADR-0005: Export ocserv split-tunnel routes as a signed render-only profile

This record is for maintainers and contributors who add the `ocserv` target or deploy its output. It records the decision to export country routes as a signed profile for OpenConnect server (`ocserv`). After reading it, you can implement `internal/ocserv` and check each invariant.

- **Status:** Proposed
- **Date:** 2026-12-28

The [ocserv split-tunnel specification](../specs/ocserv-split-tunnel.md) defines every directive, flag and limit. This record gives the reasons.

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

- A split-tunnel virtual private network (VPN) sends only selected destinations through the tunnel. `ocserv` configures them with `route` and `no-route`.
- IoSigil is an external access-profile service. It authenticates VPN users through OpenID Connect (OIDC) and issues the `groups` claim.
- `ocserv` maps the session group to the file `/etc/ocserv/config-per-group/<group>`.
- A group file contains only flat options. `ocserv` has no `include` directive.
- The `route` and `no-route` directives of a group file replace the global route directives for that group when `append-routes` is disabled (the default). Versions of `ocserv` with `append-routes` enabled add global routes instead.
- `ocserv` reads the group file at each new client login. A changed file needs no daemon restart.
- The Cisco Secure Client 5.1 admin guide documents 200 entries per IP protocol as a client UI route-display limit (recommending OS tools to inspect larger tables). Actual route ceilings depend on the client version, operating system, and tunnel mode, so operators must validate them on their fleet.
- `ocserv` 0.10.6 and later has no fixed `MAX_CONFIG_ENTRIES` limit. The server therefore does not enforce a client route budget on its own.
- [artifacts.go](../../../internal/app/artifacts.go) permits a signed manifest only for `gobgp-feed` at lines 121-134.
- [breaker.go](../../../internal/cover/breaker.go) reserves the target name `ocserv`, but no target adapter exists.

## Decision

The diagram shows the path from the country cover to the client session.

```mermaid
flowchart LR
    S["Target-country set S"] --> Subtract["Subtract rfc6890, exclude, mgmt, block"]
    Subtract --> Check{"Do all invariants and limits hold?"}
    Check -->|"No"| Stop["Exit with code 1 and publish nothing"]
    Check -->|"Yes"| Render["Render the route-only profile"]
    Render --> Sign["Sign and publish the pair"]
    Sign --> Verify["Deployment pipeline verifies the pair"]
    Verify --> Group["config-per-group file"]
    Sigil["IoSigil: OIDC groups claim"] --> Ocserv["ocserv session"]
    Group --> Ocserv
```

The next diagram shows the current targets and the package tiers. The new `ocserv` slice joins the targets in Tier 1. It has no data-plane step on the GeoRoute host.

![Control plane and data plane of georoute](../../assets/architecture-control-data-plane.svg)

### 1. Separate the product responsibilities

| Component | Responsibility | Must not |
|---|---|---|
| GeoRoute | Calculates the cover, enforces the limits, renders and optionally signs the profile | Edit `ocserv.conf`, handle OIDC or TLS credentials, write non-route options, reload or signal `ocserv` |
| IoSigil | Authenticates users and issues the `groups` claim, for example `uz-split` | Calculate IP prefixes or write route files |
| Deployment pipeline | Verifies the pair and installs the profile | Install a profile that failed verification |
| `ocserv` | Maps the session group to a group file and sends the routes to the client | Not applicable |

- `--target=ocserv` accepts only `--mode=render`.
- The new package `internal/ocserv` is a Tier 1 target slice. It can import only `internal/cover`, `internal/extras` and `internal/fsio`.
- `internal/app` passes the special-use prefixes to the slice and signs the result. It also passes the `block` cover, which the merge stage does not expose before issue #24.
- `--ocserv-group` must match `^[a-z0-9][a-z0-9._-]{0,63}$`. The pattern excludes `/` and a leading dot, so a group name cannot leave its directory.

### 2. Render only route directives

1. The profile contains one metadata comment, then `route =` lines, then `no-route =` lines.
2. The output is deterministic. The same prefixes and flags give the same bytes.
3. The profile never contains `route = default`, `0.0.0.0/0`, `::/0` or an IPv4-mapped IPv6 prefix.

An operator can install the profile directly as the group file. The group then inherits all non-route options from `ocserv.conf`. An operator can also combine the verified profile with static group options in the deployment pipeline.

### 3. Subtract the protected set

`S` is the set of target-country addresses in the families selected by `--ocserv-family` before all exclusions. The optional policy filter limits `S`. The protected set is `P = rfc6890 ∪ exclude ∪ mgmt ∪ block` within the selected families.

GeoRoute subtracts the sets in this order:

| Order | Set | Source | In `no-route =` |
|---:|---|---|---|
| 1 | `rfc6890` | `SpecialUsePrefixes` in [merge.go](../../../internal/provenance/merge.go), always active for this target | Yes |
| 2 | `exclude` | `--ocserv-exclude-file`, required and not empty | Yes |
| 3 | `mgmt` | `--ocserv-mgmt-cidrs`, optional | Yes |
| 4 | `block` | Addresses with the provenance result `block` | No |

- `mgmt` contains the public VPN endpoint and the management networks. The tunnel then cannot capture its own transport or control plane.
- `block` addresses appear in `no-route =` only if another protected set also contains them. A full `block` list would disclose threat intelligence to each client.
- No source can restore an address that this subtraction removes.

### 4. Keep the cover exact

`expansion = 0` is the default and the only mode in issue #26.

| Invariant | Formula |
|---|---|
| I1: zero-hijack safety | `route ∩ P = ∅` |
| I2: exact cover conservation | `route = S \ P` |
| I3: disjoint directives | `route ∩ no-route = ∅` |
| I4: route budget | `0 < count(route) ≤ max_routes` and `count(no-route) ≤ max_no_routes` |

GeoRoute compares address sets for I1-I3 and counts directive lines for I4. No address outside `S` can enter `route =`.

Issue #27 can add bounded lossy compaction for clients with a small budget. That mode must be opt-in and off by default.

### 5. Fail closed on route budgets

- `--ocserv-max-routes` is required. GeoRoute has no safe default because the limit depends on the client fleet.
- `--ocserv-max-no-routes` has the default `64`. The two limits are independent: to stay within a combined ceiling `B`, set `--ocserv-max-routes + --ocserv-max-no-routes <= B`.
- If the route list is empty or a limit is exceeded, GeoRoute exits with code `1` and publishes nothing.
- GeoRoute never truncates a list and never writes a part of a profile.
- The rendered profile must not exceed 1 MiB. The manifest must not exceed 4 KiB.

### 6. Use a separate signature domain

The manifest keeps the fields `sha256`, `salt` and `hmacSha256`. HKDF is the HMAC-based key derivation function from RFC 5869. Its `info` string separates the domains, as section 3.2 of that RFC describes.

| Artifact | Signed bytes | HKDF `info` |
|---|---|---|
| ocserv profile | Exact file bytes, including the final LF | `georoute-ocserv-manifest-v1` |
| GoBGP Schema v1 | RFC 8785 form of the object | `georoute-gobgp-manifest-v1` |
| GoBGP Schema v2 JSON | RFC 8785 form of the object | `georoute-gobgp-manifest-v2-json` |
| GoBGP Schema v2 NDJSON | RFC 8785 form of each record with LF | `georoute-gobgp-manifest-v2-ndjson` |

- Issue #26 must extend `validateManifestOutputFlags` to accept the `ocserv` target.
- `Sign` and `Verify` in [manifest.go](../../../internal/manifest/manifest.go) canonicalize JSON. Issue #26 must add a path that signs raw bytes.
- The verifier takes `--target=ocserv` from trusted configuration. It never detects the target from the file content.
- The verifier compares the HMAC in constant time and reads the manifest twice.
- Before installation, the deployment pipeline must parse line 1 and confirm that `target`, `schema`, `country`, `group` and `expansion` match its trusted configuration. This check prevents installing a valid profile of another group when groups share a key.

`commitPair` in [artifacts.go](../../../internal/app/artifacts.go), lines 896-937, publishes the pair with two separate atomic `rename` calls:

1. The publisher keeps hard-link snapshots of the previous files.
2. The first `rename` replaces the profile.
3. The second `rename` replaces the manifest. This rename makes the new pair visible.
4. The publisher checks file identity, syncs directories, checks published bytes and removes the snapshots.

Failure outcomes follow `commitPair`:

- Before the first `rename` succeeds, the previous pair stays untouched. If a check after the first `rename` or the manifest `rename` itself fails, GeoRoute attempts to restore the previous profile.
- If identity or byte verification after the second `rename` fails, GeoRoute attempts to restore both the previous manifest and the previous profile.
- If `syncDir` or snapshot removal fails after identity and bytes pass, the new pair can remain visible on disk while `commitPair` returns an error.
- GeoRoute treats publication as successful and updates a circuit breaker baseline only when `commitPair` returns no error.

A crash between the calls can leave a new profile with an old manifest. Verification rejects this pair.

A manifest proves integrity and origin, but not freshness. The profile contains no timestamp, and circuit breaker baseline age does not prove when a signed pair was generated. The deployment pipeline must enforce freshness from trusted deployment metadata and an artifact age limit.

### Invariant model

This SMT-LIB2 model states the invariants in the logic `QF_LIA` for the Z3 solver. It describes one arbitrary address and the directive counts of one profile. The set flags are free, so the model applies to any sets and both address families.

```lisp
(set-logic QF_LIA)
; One arbitrary address. Each flag is free, so it represents any address set.
(declare-const in_target Bool)
(declare-const in_rfc6890 Bool)
(declare-const in_exclude Bool)
(declare-const in_mgmt Bool)
(declare-const in_block Bool)
; Directive counts and configured limits of one profile.
(declare-const route_count Int)
(declare-const noroute_count Int)
(declare-const max_routes Int)
(declare-const max_noroutes Int)
(assert (and (>= route_count 0) (>= noroute_count 0)))
(assert (and (> max_routes 0) (> max_noroutes 0)))

; The subtraction steps run in the normative order.
(define-fun after_rfc6890 () Bool (and in_target (not in_rfc6890)))
(define-fun after_exclude () Bool (and after_rfc6890 (not in_exclude)))
(define-fun after_mgmt () Bool (and after_exclude (not in_mgmt)))
(define-fun after_block () Bool (and after_mgmt (not in_block)))

(define-fun protected () Bool (or in_rfc6890 in_exclude in_mgmt in_block))
(define-fun in_noroute () Bool (or in_rfc6890 in_exclude in_mgmt))
(define-fun over_budget () Bool
  (or (> route_count max_routes) (> noroute_count max_noroutes)))
(define-fun emit_profile () Bool
  (and (not (= route_count 0)) (not over_budget)))
(define-fun emitted_route () Bool (and emit_profile after_block))
(define-fun emitted_noroute () Bool (and emit_profile in_noroute))

; I1. Zero-hijack safety. Expected: unsat
(push 1)
(assert (and emitted_route protected))
(check-sat)
(pop 1)

; I2. Exact cover with expansion = 0. Expected: unsat
(push 1)
(assert emit_profile)
(assert (distinct emitted_route (and in_target (not protected))))
(check-sat)
(pop 1)

; I3. Disjoint route and no-route sets. Expected: unsat
(push 1)
(assert (and emitted_route emitted_noroute))
(check-sat)
(pop 1)

; I4. Fail-closed route budget. Expected: unsat
(push 1)
(assert emit_profile)
(assert (not (and (< 0 route_count) (<= route_count max_routes)
                  (<= noroute_count max_noroutes))))
(check-sat)
(pop 1)

; I5. A valid published route exists. Expected: sat
(push 1)
(assert emitted_route)
(check-sat)
(pop 1)
```

The expected output of Z3 5.5.0 (64-bit) is:

```text
unsat
unsat
unsat
unsat
sat
```

- The queries I1-I4 negate an invariant. The result `unsat` means that no counterexample exists.
- The query I5 asks for a valid published route. The result `sat` means that the rules do not reject every profile.
- The model covers the decision rules and not the Go code. The implementation needs its own boundary oracle and tests.
- This record stays `proposed` until issue #26 delivers `internal/ocserv` and its known-answer test (KAT) vectors.

## Consequences

- **Easier:** an operator updates the routes of one access profile without a daemon restart.
- **Easier:** a profile cannot capture the VPN endpoint if `--ocserv-mgmt-cidrs` contains it.
- **Harder:** an exact cover of a large country can exceed a conservative client route budget. GeoRoute then publishes nothing until the operator changes the scope or the budget.
- **Harder:** the operator must maintain the exclusion file and select a route budget.
- **Harder:** a combined group file differs from the signed bytes. The pipeline must verify the profile before it combines the files.
- **Maintenance:** maintainers support a fourth signature domain with its own KAT vectors and cross-domain rejection tests.
- **Maintenance:** issue #26 must add `internal/ocserv` to the import rules in [architecture.go](../../../internal/repoquality/architecture.go).
- **Maintenance:** the [circuit breaker contract](../circuit-breaker.md) sets the `ocserv` commit point after acceptance by the service. GeoRoute does not observe the service, so issue #26 must change it to successful publication.

## Alternatives

| Alternative | Reason not chosen |
|---|---|
| Edit `ocserv.conf` and reload the daemon | GeoRoute would need write access to a file with credentials and authentication options |
| Write a complete group file with `dns` and `ipv4-network` | These options belong to the VPN operator, and GeoRoute has no source for their values |
| Let IoSigil calculate the prefixes | A second implementation of the cover and exclusion rules could differ from GeoRoute |
| Truncate the list at the route budget | The client would send a part of the country traffic outside the tunnel without an error |
| Merge prefixes with lossy supernets by default | The tunnel would capture addresses outside `S`, which violates I2 |
| Reuse the GoBGP signature domain | A valid manifest of one artifact type could authenticate another type |

## Evidence

- [artifacts.go](../../../internal/app/artifacts.go) implements the manifest flag check, the pair publication and the rollback.
- [manifest.go](../../../internal/manifest/manifest.go) implements HKDF, HMAC and the double read at lines 141-162.
- [merge.go](../../../internal/provenance/merge.go) defines the special-use prefixes at lines 677-721.
- [extras.go](../../../internal/extras/extras.go) defines `LoadNonEmptyCanonicalCIDRs`, which rejects an empty file.
- [architecture.go](../../../internal/repoquality/architecture.go) defines the permitted imports at lines 45-87.
- [Invariant model](#invariant-model) contains the solver input and output verified with Z3 5.5.0 (64-bit).
- Official `ocserv` manual and changelog document `config-per-group` flat options, global route replacement and `append-routes`; Cisco Secure Client 5.1 admin guide documents the 200-route-per-IP-protocol UI display limit. Issue #26 must test deployed versions end to end.
