---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "accepted"
date: "2026-12-26"
---

# ADR-0003: Adopt four-tier vertical-slice package architecture

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Prior to this decision, 35 Go source and test files lived flat in the repository root as a single `package main`, alongside `ci/metadata.go` and four helper subpackages (`internal/cover`, `internal/ipintel`, `internal/manifest`, `internal/provenance`, `internal/providers`, `internal/repoquality`). Placing CLI flag parsing, RIPE Stat HTTP transport, `bgp.tools` streaming, FRRouting `vtysh` rollback, `nftables` execution, GoBGP schema-1 rendering, Cisco IOS XE SSH sessions, and Prometheus HTTP probes in one package namespace allowed direct access to unexported identifiers across unrelated subsystems and prevented independent slice testing.

## Decision

1. Decompose the module into three thin command entrypoints under `cmd/` (`cmd/georoute`, `cmd/repoquality`, `cmd/cimetadata`) and isolated packages under `internal/`, keeping zero `.go` files at the repository root.
2. Organize `internal/` into a strict four-tier acyclic dependency graph pointing inward toward pure domain logic:
   - **Tier 0 — Pure domain and file-safety primitives:** `internal/cover`, `internal/manifest`, `internal/provenance` (pure CIDR algebra, RFC 8785 canonical JSON/HMAC, and 128-bit sweep-line merge with zero OS, process, or HTTP imports) and `internal/fsio` (`O_NOFOLLOW` bounded readers, `AtomicWrite`, and `flock` locks with zero internal imports). `internal/sourcehttp` provides source TLS, retry and validator policy without internal imports.
   - **Tier 1 — Independent vertical slices:** runtime observability (`internal/telemetry`), prefix source adapters (`internal/extras`, `internal/ripe`, `internal/ipintel`, `internal/providers`, `internal/bgptools`), and routing target adapters (`internal/frr`, `internal/gobgp`, `internal/iosxe`). Source slices never import target slices or `telemetry`; target slices never import network source slices or each other.
   - **Tier 2 — Composition and policy enforcement:** `internal/app` wires CLI flags, `GEOROUTE_*` environment variables, source pipelines, and target dispatch; `internal/repoquality` enforces repository and architecture policy with zero internal dependencies.
   - **Tier 3 — Command entrypoints:** `cmd/georoute` preserves `-ldflags "-X main.version=..."`, signal handling, and exit codes while delegating execution to `internal/app.RunCLI`.
3. Forbid catch-all horizontal package names (`util`, `utils`, `common`, `misc`, `types`, `helpers`, `shared`, `controllers`, `services`, `repositories`, `models`, `handlers`).
4. Enforce the dependency manifest, pure-domain import ban, root `.go` ban, and cycle check automatically in `cmd/repoquality` via `go/parser` AST inspection.

## Consequences

- Each source adapter and each routing target (`frr`, `gobgp`, `iosxe`) compiles and runs `-race` + `goleak` tests in isolation without spinning up unrelated subsystems.
- Adding a new internal package or a new cross-package import edge requires an explicit update to the architecture manifest in [../../../internal/repoquality/architecture.go](../../../internal/repoquality/architecture.go) and architectural review.
- Public CLI flags, `GEOROUTE_*` variables, Prometheus metric series, GoBGP schema-1 JSON output, FRR marker syntax, IOS XE output, and `-X main.version` linker stamping remain unchanged; build invocations target `./cmd/georoute` and `./cmd/cimetadata`.

## Alternatives

| Alternative | Reason not chosen |
|---|---|
| Keep all runtime code in root `package main` | Allows accidental cross-subsystem coupling through package-private state and prevents isolated slice verification |
| Horizontal layers (`internal/controllers`, `internal/services`, `internal/models`) | Scatters a single routing target or feed adapter across multiple directories and couples unrelated features horizontally |
| Export public packages under `pkg/` | Expands external Go module API compatibility surface without an external library consumer |

## Evidence

- Enforced by [../../../internal/repoquality/architecture.go](../../../internal/repoquality/architecture.go) (`no-root-go-file`, `no-generic-package-name`, `architecture-import-boundary`, `architecture-domain-purity`, `architecture-import-cycle`).
- Entrypoint wiring in [../../../cmd/georoute/main.go](../../../cmd/georoute/main.go) and [../../../internal/app/app.go](../../../internal/app/app.go); transaction topology in [../architecture/overview.md](../architecture/overview.md).
