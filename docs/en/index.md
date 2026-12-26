---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# GeoRoute documentation

This index organizes the `georoute` engineering and operational documentation by task. Network operators and contributors can find architecture contracts, CLI references, deployment steps, and day-2 runbooks here.

## Documentation by task

| Task | Document |
|---|---|
| Understand control-plane and data-plane separation | [architecture/overview.md](architecture/overview.md) |
| Combine RIR, IPinfo, IPLocate, DB-IP, MRT, Geofeed, and RPKI sources | [data-sources.md](data-sources.md) |
| Reproduce multi-source cgroup v2 memory and CPU cycle benchmarks | [benchmarks.md](benchmarks.md) |
| Look up CLI flags, `GEOROUTE_*` variables, and metrics | [configuration.md](configuration.md) |
| Deploy an exit node in oneshot or daemon mode | [deployment.md](deployment.md) |
| Troubleshoot BGP advertisements or packet marks on call | [runbooks/operations.md](runbooks/operations.md) |
| Integrate the TLS 1.3 IP intelligence feed source | [ipintel-client.md](ipintel-client.md) |
| Sign GoBGP feeds (RFC 8785) and enforce CIDR drop limits | [manifest-and-diff.md](manifest-and-diff.md) |
| Read the circuit breaker contract for degraded prefix covers | [circuit-breaker.md](circuit-breaker.md) |
| Review trust boundaries and fail-closed defenses | [security/threat-model.md](security/threat-model.md) |
| Check repository naming rules and identifier counters | [standards/naming.md](standards/naming.md) |
| Check Go 1.27.5 style, linting, and container CI rules | [standards/coding-style.md](standards/coding-style.md) |
| Execute dual-host mirroring, release PR gates, and recovery | [releasing.md](releasing.md) |
| Look up project terms and abbreviations | [glossary.md](glossary.md) |
| Read immutable architecture decision records | [adr/README.md](adr/README.md) |
| Propose a cross-cutting design change (RFC) | [rfc/README.md](rfc/README.md) |

Russian translations mirror this tree 1:1 under [../ru/index.md](../ru/index.md).
