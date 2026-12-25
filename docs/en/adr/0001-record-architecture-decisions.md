---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "accepted"
date: "2026-06-15"
---

# ADR-0001: Record architecture decisions and RFC proposals

- **Status:** Accepted
- **Date:** 2026-06-15

## Context

`georoute` mutates production BGP configurations (`frr.conf`, `vtysh`), kernel `nftables` sets, cryptographic feed manifests, and remote router configurations. Choices about transaction ordering, wire formats, and trust boundaries carry operational blast radius if reversed later without context.

## Decision

1. Record every irreversible or cross-boundary technical decision as a numbered ADR under `docs/en/adr/` with an exact Russian mirror under `docs/ru/adr/`.
2. Draft cross-cutting proposals under review in `docs/en/rfc/` (`docs/ru/rfc/`) before implementation; convert accepted proposals into immutable ADRs.
3. Allocate ADR numbers monotonically in [README.md](README.md) and never reuse retired numbers.

## Consequences

- Contributors must update the ADR registry and maintain bilingual parity (`bilingual-doc-parity` in `cmd/repoquality`) when recording decisions.
- Reviewers can verify transaction invariants and wire-compatibility constraints directly in version control.

## Alternatives

| Alternative | Reason not chosen |
|---|---|
| Track design rationale only in pull request threads | Pull request discussions are not versioned next to code and drift across repository transfers |
| Maintain an external wiki | External wikis lack CI link checking, CODEOWNERS review, and atomic change history |

## Evidence

- Enforced by `cmd/repoquality` (`internal/repoquality/markdown.go`) and [../../AGENTS.md](../../../AGENTS.md).
