---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "draft"
doc_type: "rfc"
template: "../templates/rfc.md"
---

# RFC-NNNN: `<Proposed change>`

This proposal is for maintainers and owners of `<affected components>`. It describes one change for review before implementation. After reading it, you can accept, reject or correct the design.

> Guidance: Allocate the number in the RFC registry. Replace each value in angle brackets. The example proposes a hypothetical status file. Delete all guidance blocks.

## Summary

> Guidance: State the change and its result in at most three sentences.

GeoRoute writes a JSON status file after each successful cycle. An external monitor reads the file without access to the HTTP server.

## Motivation

> Guidance: State the problem and link to measured evidence. Name what happens without the change.

- A oneshot run has no HTTP server.
- A monitor can read only the time in the `last-success` file.
- The monitor cannot read the country or the prefix count from that file.

## Audience

> Guidance: Name each affected group and what changes for it.

| Group | Change |
|---|---|
| Operators | Can enable one new output file |
| Monitor authors | Can read a versioned JSON schema |
| Maintainers | Must keep the schema compatible |

## Design

> Guidance: Give enough detail to implement the change. Define formats, interfaces, state ownership and sequence.

The proposed schema has these fields:

```json
{
  "schema_version": 1,
  "country": "UZ",
  "target": "file",
  "prefix_count": 1,
  "sample_prefix": "192.0.2.0/24",
  "completed_at": "2026-12-27T12:00:00Z"
}
```

| Field | Type | Constraint |
|---|---|---|
| `schema_version` | Integer | `1` |
| `country` | String | Two uppercase ASCII letters |
| `target` | String | Name of the selected target |
| `prefix_count` | Integer | Greater than `0` |
| `sample_prefix` | String | Canonical CIDR prefix |
| `completed_at` | String | RFC 3339 time in UTC |

GeoRoute owns the file. The monitor has read-only access.

```mermaid
sequenceDiagram
    participant G as georoute
    participant T as Target
    participant S as Status file
    participant M as Monitor
    G->>T: Commit the prefix cover
    alt Commit succeeds
        T-->>G: Success
        G->>S: Write, sync and rename the file
        M->>S: Read the status
    else Commit fails
        T-->>G: Error
        G->>G: Keep the previous file and report failure
    end
```

## Invariants

> Guidance: List conditions that hold during every success and failure.

1. The file describes only a committed target.
2. A reader sees a complete old file or a complete new file.
3. The file contains no credentials.

## Failure modes

> Guidance: Cover errors, timeouts, crashes and invalid input. State the final state and the signal.

| Failure | Final state | Signal |
|---|---|---|
| The target rejects the cover | The previous status file stays | Failed cycle |
| The status write fails | The target stays committed | Failed cycle with a write error |
| The process stops before the rename | The previous status file stays | Old `completed_at` value |

## Drawbacks

> Guidance: State the cost of the change, including maintenance.

- Maintainers must keep another public schema compatible.
- A status write can fail after the target commit.

## Alternatives

> Guidance: Include the option to make no change.

| Alternative | Advantage | Reason not chosen |
|---|---|---|
| Make no change | No new schema | A oneshot monitor still lacks the prefix count |
| Parse logs | No new file | Log text is not a stable interface |

## Rollout and rollback

> Guidance: Use measurable criteria. Give a rollback for each stage.

| Stage | Action | Exit criterion | Rollback |
|---:|---|---|---|
| 1 | Release the option as disabled | All existing tests pass without changes | Revert the change |
| 2 | Enable it on one node | 14 consecutive cycles write a valid file | Disable the option |
| 3 | Document it for all nodes | No open schema defect | Remove the recommendation |

## Open questions

> Guidance: Resolve every question before acceptance. Move the answer to the design.

- [ ] Who approves an incompatible schema change?
- [ ] Which file mode does the monitor need?

## Decision

> Guidance: Keep `Pending` during the review. After acceptance, link to the ADR that records the decision.

- **Result:** Pending
- **Date:** YYYY-MM-DD
- **ADR:** Not allocated

Related records: [RFC registry](../rfc/README.md) and [ADR registry](../adr/README.md).
