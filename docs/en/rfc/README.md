---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Request for comments (RFC) proposals

An RFC is a design proposal under review before implementation. Once accepted and implemented, its final decision is recorded as an immutable ADR under [../adr/README.md](../adr/README.md).

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Review
    Review --> Accepted
    Review --> Rejected
    Review --> Withdrawn
    Accepted --> [*]
```

## Required RFC sections

Every new proposal (`NNNN-<kebab-slug>.md`) must include:

1. **Summary and motivation** — the operational constraint or gap backed by measured evidence.
2. **Design and wire/file formats** — exact schemas, CLI flags, state ownership, and transaction sequence.
3. **Invariants and failure modes** — fail-closed behavior on network error, timeout, malformed input, or partial apply.
4. **Alternatives and rollout/rollback plan** — measurable exit criteria and byte-exact rollback steps.
5. **Open questions** — all open questions must be resolved before moving to `Accepted`.

## Active proposals

No open RFC proposals are currently under review.
