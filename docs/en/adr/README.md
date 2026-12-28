---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Architecture decision records (ADR)

This registry is for maintainers and contributors who change the `georoute` design. It lists every issued architecture decision record (ADR) and defines the record lifecycle. Use it to find a decision or to allocate the next number.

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

| Status | Meaning |
|---|---|
| `proposed` | The record is under review and can change |
| `accepted` | The decision applies. The body is frozen |
| `rejected` | Reviewers declined the decision |
| `superseded` | A later ADR replaces the decision |
| `deprecated` | The decision no longer applies and has no replacement |

Accepted records are immutable. A later change allocates a new number and marks the older record `superseded-by: ADR-NNNN`. For `0001`, `0002` and `0003`, only this registry records the replacement.

## Issued ADR numbers

| Number | Title | Status | Date |
|---|---|---|---|
| [ADR-0001](0001-record-architecture-decisions.md) | Record architecture decisions and RFC proposals | Accepted | 2026-06-15 |
| [ADR-0002](0002-separate-bgp-origin-from-nftables-pbr.md) | Separate BGP route origination from nftables policy routing | Accepted | 2026-06-15 |
| [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) | Adopt four-tier vertical-slice package architecture | Accepted | 2026-12-26 |
| [ADR-0004](0004-gobgp-feed-schema-v2-multi-policy.md) | Publish policy groups in GoBGP feed Schema v2 | Accepted | 2026-12-28 |
| [ADR-0005](0005-ocserv-split-tunnel-export-contract.md) | Export ocserv split-tunnel routes as a signed render-only profile | Accepted | 2026-12-28 |
| [ADR-0006](0006-grctl-operator-cli-architecture.md) | Build the operator CLI grctl as a separate binary over one Protobuf contract | Accepted | 2026-12-28 |
| [ADR-0007](0007-control-plane-api-contract.md) | Expose the control plane through one Protobuf contract, two transports and one policy path | Accepted | 2026-12-28 |

The next free number is `0008`.

## Create a record

1. Copy the [ADR template](../templates/adr.md) in both languages from the repository root. Replace the example slug:

   ```bash
   cp docs/en/templates/adr.md docs/en/adr/0008-example-decision.md
   cp docs/ru/templates/adr.md docs/ru/adr/0008-example-decision.md
   ```

2. Replace the example content and delete every guidance block.
3. Set `date` and `last_reviewed` in both files.
4. Add one row to this registry and to its Russian counterpart.
5. Follow the checks in the [documentation standard](../standards/documentation.md).

If the design still needs a review, start with an [RFC](../rfc/README.md).
