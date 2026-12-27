---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Request for comments (RFC) proposals

This registry is for contributors who propose a cross-cutting `georoute` change. It defines the lifecycle and required content of a request for comments (RFC) and lists active proposals. Use it to submit a proposal that reviewers can accept or reject.

An RFC describes a design before implementation. After acceptance and implementation, an immutable [ADR](../adr/README.md) records the final decision.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Review
    Review --> Accepted
    Review --> Rejected
    Review --> Withdrawn
    Accepted --> [*]
    Rejected --> [*]
    Withdrawn --> [*]
```

| Status | Meaning |
|---|---|
| `draft` | The author completes the proposal |
| `review` | Reviewers examine the design |
| `accepted` | The design is approved. An ADR records the decision |
| `rejected` | Reviewers declined the design |
| `withdrawn` | The author stopped the proposal |

## Required RFC sections

Every new proposal (`NNNN-<kebab-slug>.md`) must include:

1. **Summary and motivation** — the operational constraint or gap backed by measured evidence.
2. **Design and wire/file formats** — exact schemas, CLI flags, state ownership, and transaction sequence.
3. **Invariants and failure modes** — fail-closed behavior on network error, timeout, malformed input, or partial apply.
4. **Alternatives and rollout/rollback plan** — measurable exit criteria and byte-exact rollback steps.
5. **Open questions** — the author must resolve all open questions before the status changes to `Accepted`.

## Create a proposal

1. Copy the [RFC template](../templates/rfc.md) in both languages from the repository root. Replace the example slug:

   ```bash
   cp docs/en/templates/rfc.md docs/en/rfc/0001-example-proposal.md
   cp docs/ru/templates/rfc.md docs/ru/rfc/0001-example-proposal.md
   ```

2. Replace the example content and delete every guidance block.
3. Set `last_reviewed` in both files.
4. Add one row to the table below and to its Russian counterpart.
5. Follow the checks in the [documentation standard](../standards/documentation.md).

## Active proposals

| Number | Title | Status | Date |
|---|---|---|---|
| — | No open RFC proposals are currently under review | — | — |

The next free number is `0001`.
