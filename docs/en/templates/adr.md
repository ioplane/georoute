---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "proposed"
date: "YYYY-MM-DD"
doc_type: "adr"
template: "../templates/adr.md"
---

# ADR-NNNN: `<Decision in the imperative>`

This record is for maintainers and contributors who change `<component>`. It records one decision and its reasons. After reading it, you can apply the decision and find its evidence.

- **Status:** Proposed
- **Date:** YYYY-MM-DD

> Guidance: Allocate the number in the ADR registry. Replace each value in angle brackets. The example describes a render-only Helm default. Delete all guidance blocks.

## Lifecycle

> Guidance: Keep this diagram. After acceptance, do not change the record. A new ADR replaces an old decision.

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

> Guidance: State constraints and observed behavior. Link to measurements. Do not retell the discussion.

- The chart runs in a cluster without access to a host FRR process.
- The container runs without root privileges and with a read-only root filesystem.
- An operator needs a prefix list before a router integration exists.

## Decision

> Guidance: Use the present tense. Number the decisions if there is more than one.

1. The chart uses the `file` target by default.
2. The default mode is `render`. It does not change a router.
3. An operator selects another target explicitly.

```yaml
mode: deployment
georoute:
  country: UZ
  target: file
  targetMode: render
  targetOutput: "-"
  refreshInterval: 12h
```

## Consequences

> Guidance: State what becomes easier, what becomes harder and what needs maintenance.

- **Easier:** a new installation cannot change BGP routes by default.
- **Harder:** an operator must configure a target before routes change.
- **Maintenance:** maintainers test the default values and each supported target.

## Alternatives

> Guidance: List real options. Give one verifiable reason for each rejection.

| Alternative | Reason not chosen |
|---|---|
| Use `iosxe` with `apply` by default | It needs a router address, a private key and a `known_hosts` file |
| Require the operator to select a target | The chart cannot start with its default values |

## Evidence

> Guidance: Link to code, measurements, issues or vendor documentation. Each link must prove a statement in this record.

- [Helm values](../../../deploy/helm/georoute/values.yaml) contain the defaults.
- [Helm guide](../helm.md) describes the installation.
- [ADR registry](../adr/README.md) contains the issued numbers.
