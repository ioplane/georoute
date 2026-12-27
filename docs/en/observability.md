---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Circuit breaker observability

## Trip counter

The daemon exports `georoute_circuit_breaker_trips_total{country,target,family,policy,reason}` at `/metrics`.
Each tripped key increments the counter once per cycle, including dry runs and overrides.
GeoRoute logs oneshot override trips as structured `slog` records and counts them in-process, while Prometheus can scrape metrics over HTTP only in daemon mode.
The country uses lowercase letters. The family is `ipv4` or `ipv6`.
The policy is `aggregate`, `201`, `202` or `203`. Successful checks create no `none` series.

To find trips in the last hour, run this query in Prometheus.

```promql
sum by (country, target, family, policy, reason) (increase(georoute_circuit_breaker_trips_total[1h]))
```

## Decision log

At log level `info`, GeoRoute records one decision per active key.
Use `run_id`, `country`, `target`, `instance`, `family` and `policy` to identify the cycle and key.
The field `state_file` identifies the baseline. The field `cold_start` indicates a missing baseline.
The fields `drop_ratio` and `churn_ratio` contain exact fractions or `null` when integrity checks prevent comparison.

- If `allowed=false`, GeoRoute blocks the entire target. Check `reason` before retrying.
- If `overridden=true`, GeoRoute keeps the original reason. Check the cycle result to confirm publication.
- If baseline persistence fails, the target stays committed. GeoRoute reports a failed cycle and leaves `last-success` unchanged.

After a failed cycle, `/ready` and `/readyz` return `503` until the next successful cycle.
`/live` stays at `200` until HTTP server shutdown, when all three probes return `503`.

See the [reasons and recovery procedures](circuit-breaker.md) and [HTTP configuration](configuration.md).
