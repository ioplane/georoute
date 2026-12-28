---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "index"
template: "templates/README.md"
---

# GeoRoute documentation

This index is for network operators and contributors who use or change `georoute`. It lists every active document by task. Use it to open the one document that answers your question.

## Quick start

Check a country feed without a change to the system. This command needs only the installed binary and HTTPS access:

```bash
georoute --country=UZ --dry-run
```

Expected result: exit code `0` and a `dry-run summary` record with the prefix counts. To install the binary, start with the [deployment guide](deployment.md).

## Navigation map

```mermaid
flowchart LR
    Index["Documentation index"] --> Arch["Architecture"]
    Index --> Ops["Operations and how-to"]
    Index --> Ref["Reference"]
    Index --> Std["Standards and templates"]
    Index --> Dec["Decisions"]
    Arch --> ArchDocs["Overview, streaming, threat model"]
    Ops --> OpsDocs["Deployment, Helm, runbook, manifests, benchmarks, releases"]
    Ref --> RefDocs["Configuration, observability, sources, IP intelligence, circuit breaker, GoBGP Schema v2, ocserv split-tunnel, grctl CLI, control plane API, glossary"]
    Std --> StdDocs["Documentation, naming, coding style, templates"]
    Dec --> DecDocs["ADR and RFC registries"]
```

## Architecture

| Task | Document |
|---|---|
| Understand control-plane and data-plane separation | [architecture/overview.md](architecture/overview.md) |
| Understand the streaming multi-source merge | [architecture.md](architecture.md) |
| Review trust boundaries and fail-closed defenses | [security/threat-model.md](security/threat-model.md) |

## Operations and how-to

| Task | Document |
|---|---|
| Deploy an exit node in oneshot or daemon mode | [deployment.md](deployment.md) |
| Deploy on Kubernetes as a Deployment or CronJob | [helm.md](helm.md) |
| Troubleshoot BGP advertisements or packet marks on call | [runbooks/operations.md](runbooks/operations.md) |
| Sign GoBGP feeds (RFC 8785) and enforce CIDR drop limits | [manifest-and-diff.md](manifest-and-diff.md) |
| Reproduce multi-source cgroup v2 memory and CPU cycle benchmarks | [benchmarks.md](benchmarks.md) |
| Execute dual-host mirroring, release PR gates, and recovery | [releasing.md](releasing.md) |

## Reference

| Task | Document |
|---|---|
| Look up CLI flags, `GEOROUTE_*` variables, and exit codes | [configuration.md](configuration.md) |
| Look up HTTP probes, Prometheus and OpenMetrics 1.0 metrics, log fields, and OTLP/gRPC and OTLP/HTTP exporters | [observability.md](observability.md) |
| Combine RIR, IPinfo, IPLocate, DB-IP, MRT, Geofeed, and RPKI sources | [data-sources.md](data-sources.md) |
| Integrate the TLS 1.3 IP intelligence feed source | [ipintel-client.md](ipintel-client.md) |
| Read the circuit breaker contract for degraded prefix covers | [circuit-breaker.md](circuit-breaker.md) |
| Look up GoBGP feed Schema v2 fields, flags, and validation rules | [specs/gobgp-feed-schema-v2.md](specs/gobgp-feed-schema-v2.md) |
| Look up ocserv split-tunnel directives, flags, and route budgets | [specs/ocserv-split-tunnel.md](specs/ocserv-split-tunnel.md) |
| Look up `grctl` commands, configuration, and exit codes | [specs/grctl-cli.md](specs/grctl-cli.md) |
| Look up control plane API operations, roles, and errors | [specs/control-plane-api.md](specs/control-plane-api.md) |
| Look up project terms and abbreviations | [glossary.md](glossary.md) |

## Standards and templates

| Task | Document |
|---|---|
| Write a document pair that passes the gate and the review | [standards/documentation.md](standards/documentation.md) |
| Check repository naming rules and identifier counters | [standards/naming.md](standards/naming.md) |
| Check Go 1.27.5 style, linting, and container CI rules | [standards/coding-style.md](standards/coding-style.md) |
| Choose a template for a new document | [templates/README.md](templates/README.md) |

The catalog contains the templates for [architecture](templates/architecture.md), [how-to](templates/howto.md), [reference](templates/reference.md), [runbook](templates/runbook.md), [ADR](templates/adr.md) and [RFC](templates/rfc.md) documents.

## Decisions

| Task | Document |
|---|---|
| Read immutable architecture decision records | [adr/README.md](adr/README.md) |
| Read why the project records decisions | [ADR-0001](adr/0001-record-architecture-decisions.md) |
| Read why BGP origination is separate from policy routing | [ADR-0002](adr/0002-separate-bgp-origin-from-nftables-pbr.md) |
| Read why packages form four tiers | [ADR-0003](adr/0003-adopt-vertical-slice-package-architecture.md) |
| Read why Schema v2 publishes policy groups (accepted) | [ADR-0004](adr/0004-gobgp-feed-schema-v2-multi-policy.md) |
| Read why GeoRoute renders route-only ocserv profiles with optional signed manifests (accepted) | [ADR-0005](adr/0005-ocserv-split-tunnel-export-contract.md) |
| Read why the operator CLI `grctl` is a separate binary (accepted) | [ADR-0006](adr/0006-grctl-operator-cli-architecture.md) |
| Read why the control plane API has two transports and one policy path (accepted) | [ADR-0007](adr/0007-control-plane-api-contract.md) |
| Propose a cross-cutting design change (RFC) | [rfc/README.md](rfc/README.md) |

Russian translations mirror this tree 1:1 under [../ru/index.md](../ru/index.md).
