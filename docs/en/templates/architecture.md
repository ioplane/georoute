---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "architecture"
template: "../templates/architecture.md"
---

# Architecture of `<component>`

This document is for `<audience, for example contributors who change the apply pipeline>`. It explains how `<component>` works and why. After reading it, you can `<result, for example change one stage without breaking an invariant>`.

> Guidance: Replace each value in angle brackets. The example below describes the FRR and nftables transaction. Replace it with your design and delete all guidance blocks.

## Problem statement

> Guidance: State the constraint and its measured effect. Link to the evidence. Do not describe the solution here.

An exit node needs two views of the same country prefixes:

1. The control plane advertises the prefixes to BGP peers.
2. The data plane marks matching packets and sends them to the local uplink.

If the views differ, the node attracts traffic that it cannot route correctly.

## Topology

> Guidance: Use an SVG for the complete topology and Mermaid for one flow. Describe the SVG content in the text.

The SVG shows the prefix input, the FRR transaction, the alternative targets and the package tiers.

![Control plane and data plane of georoute](../../assets/architecture-control-data-plane.svg)

The Mermaid diagram shows only the order of one successful update.

```mermaid
flowchart LR
    Cover["Verified prefix cover"] --> Check["Check vtysh -C and nft -c -f -"]
    Check --> Sets["Replace nftables sets"]
    Sets --> Routes["Update frr.conf and bgpd"]
    Routes --> Verify["Verify sets and networks"]
```

## Invariants and failure behavior

> Guidance: List what must hold during every failure. For each failure, name the final state and the signal to the operator.

- GeoRoute updates both nftables sets before it advertises new BGP routes.
- GeoRoute holds `.georoute-frr.lock` during the complete transaction.
- A failed check stops the update before any live change.

| Failure | Final state | Signal |
|---|---|---|
| `vtysh -C` rejects the candidate | File, sets and BGP networks stay unchanged | Exit code `1` |
| Apply fails and rollback succeeds | Previous file, sets and BGP networks are restored | `apply failed and rollback verified` |
| Rollback fails | State is unconfirmed | `rollback failed` and exit code `1` |

## Configuration or code example

> Guidance: Show the smallest configuration or interface that makes the design concrete. Use only documentation addresses and ASNs.

```yaml
# Helm values for a render-only instance.
mode: deployment
georoute:
  country: UZ
  target: file
  targetMode: render
  refreshInterval: 12h
```

## Package and component boundaries

> Guidance: Name the owner of each responsibility and each forbidden dependency.

| Component | Owns | Must not import |
|---|---|---|
| `internal/app` | Source selection and target dispatch | — |
| `internal/frr` | FRR and nftables transaction | Source packages or other targets |
| `internal/cover` | CIDR algebra | HTTP, process or filesystem packages |

The [package architecture ADR](../adr/0003-adopt-vertical-slice-package-architecture.md) records these boundaries.

## Verification

> Guidance: Give a command that proves the documented property. State the expected result.

Run both commands inside the development container:

```bash
go run ./cmd/repoquality
go test -race ./internal/frr ./internal/cover
```

Expected result: both commands exit with code `0`. The first command also checks the package import boundaries.
