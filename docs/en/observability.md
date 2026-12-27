---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Observability reference

This reference is for operators who monitor `georoute`. It lists the HTTP probes, the Prometheus metrics and the structured log fields. Use it to build alerts and to find the cause of a failed cycle or a circuit breaker trip.

## Signal flow

HTTP is available only in daemon mode. It requires `--http-addr` and a positive `--refresh-interval`. Logs go to stderr in every mode.

```mermaid
sequenceDiagram
    participant C as Refresh cycle
    participant M as last-success marker
    participant H as HTTP server
    participant P as Prometheus or probe
    participant L as slog on stderr
    C->>L: Write records with run_id, trace_id, span_id, country
    alt The cycle succeeds
        C->>M: Replace the timestamp atomically
        C->>H: Set the cycle state to success
    else The cycle or marker write fails
        C->>H: Set the cycle state to failed
    end
    P->>H: GET /live
    H-->>P: 200 until server shutdown
    P->>H: GET /ready
    H->>M: Read the marker age
    alt Last cycle succeeded and age is within ready-max-age
        H-->>P: 200
    else Otherwise
        H-->>P: 503
    end
    P->>H: GET /metrics
    H-->>P: Prometheus text or OpenMetrics with exemplars
```

## HTTP endpoints

| Endpoint | `200` | `503` |
|---|---|---|
| `/live` | From startup, including during source, cycle and marker errors | Only during HTTP server shutdown |
| `/ready`, `/readyz` | After a successful cycle in this process with a fresh `last-success` marker | Before the first success, after a failed cycle, during shutdown, or when the marker is missing, invalid or stale |
| `/metrics` | Prometheus metrics | During HTTP server shutdown |
| `/debug/pprof/` | Only with `--enable-pprof` on a loopback address | During HTTP server shutdown |

`--ready-max-age` (default `24h`) sets the maximum marker age. After a failed cycle, `/ready` and `/readyz` return `503` until the next successful cycle, even with a fresh marker. `/live` stays at `200` until HTTP server shutdown, when all three probes return `503`.

## Metrics

The label `country` uses lowercase letters. Each `result` label is `success` or `error`, unless the table states another value.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `georoute_runs_total` | Counter | `country`, `result` | Full cycles by result |
| `georoute_fetches_total` | Counter | `country`, `source`, `result` | Feed fetch attempts. The source is `fresh`, `cache`, `ipintel` or a provider name |
| `georoute_nft_applies_total` | Counter | `country`, `result` | `nft` set replacement attempts |
| `georoute_frr_reloads_total` | Counter | `country`, `result` | FRR apply or reload calls. The result can also be `rolled_back` |
| `georoute_skipped_overlap_total` | Counter | `country` | Refresh ticks dropped because the previous cycle was still running |
| `georoute_degraded_sources_total` | Counter | `country`, `source`, `reason` | Optional enrichment failures that did not stop the cycle |
| `georoute_provider_cache_stale_total` | Counter | `provider` | Verified stale snapshots served after transient source failures |
| `georoute_circuit_breaker_trips_total` | Counter | `country`, `target`, `family`, `policy`, `reason` | Circuit breaker trips, including overrides |
| `georoute_prefixes` | Gauge | `country`, `family`, `source` | Prefixes in the last aggregated set. The family is `v4` or `v6` |
| `georoute_last_success_unixtime` | Gauge | `country` | Unix time of the last successful cycle |
| `georoute_cache_age_seconds` | Gauge | `country` | Age of the RIPE feed cache on disk |
| `georoute_run_duration_seconds` | Histogram | `country`, `result` | Duration of a full cycle |
| `georoute_fetch_duration_seconds` | Histogram | `country`, `source` | Duration of a feed fetch with retries and fallback |
| `georoute_nft_apply_duration_seconds` | Histogram | `country` | Duration of the `nft` set replacement |
| `georoute_frr_reload_duration_seconds` | Histogram | `country` | Duration of the FRR reload or incremental `vtysh` call |

The endpoint also exports the Go runtime, process and build metrics of the Prometheus client.

### OpenMetrics 1.0

The `Accept` header selects the format for `/metrics`. Classic clients receive `text/plain; version=0.0.4` without exemplars.
OpenMetrics clients receive `application/openmetrics-text; version=1.0.0; charset=utf-8`. The response ends with `# EOF`.

GeoRoute adds a `trace_id` exemplar to counters and duration histogram buckets for cycles, fetches, nft updates and FRR reloads.
The exemplar links a sample to cycle logs without adding a time series label.
GeoRoute records observations without an exemplar when the trace ID is missing or invalid.

### Circuit breaker trip counter

The daemon exports `georoute_circuit_breaker_trips_total{country,target,family,policy,reason}` at `/metrics`.

- Each tripped key increments the counter once per cycle, including dry runs and overrides.
- GeoRoute logs oneshot override trips as structured `slog` records and counts them in-process. Prometheus can scrape metrics over HTTP only in daemon mode.
- The family is `ipv4` or `ipv6`.
- The policy is `aggregate`, `201`, `202` or `203`.
- Successful checks create no `none` series.

## Log fields

`--log-format=json` writes one JSON object per line. `--log-level` sets the minimum level. Cycle records in JSON and text include `country` and three correlation fields.
`run_id` identifies the cycle. The W3C identifiers `trace_id` and `span_id` identify the trace and span.
They contain 32 and 16 lowercase hexadecimal digits respectively. Neither value can consist entirely of zeros.
The logger fills missing fields from the context and writes each identifier once at top level, even inside `slog` groups.
Explicit record attributes override child logger attributes, which override context values.

GeoRoute replaces secrets with `[REDACTED]` in both formats, including nested groups.
It masks token, password, secret, credential, authorization, cookie, HMAC and private key fields regardless of case.
Examples include `client_secret`, `x-api-key`, `signing_key` and `manifest_key`.
GeoRoute preserves `*_file`, `*_path`, `cache_key` and `public_key` unless their values contain secrets.
It scans messages, strings and errors for Bearer and Basic credentials, PEM private keys and URL credentials.
It masks query values for `token`, `api_key`, `apikey`, `key`, `access_token`, `secret`, `password` and `auth`.

At log level `info`, GeoRoute records one `circuit breaker decision` per active key:

| Field | Meaning |
|---|---|
| `run_id`, `country`, `target`, `instance`, `family`, `policy` | Identify the cycle and the key |
| `state_file` | Path of the baseline |
| `reason` | Trip reason, or `none` |
| `allowed` | `false` if GeoRoute blocks the entire target |
| `overridden` | `true` if an override allowed the trip |
| `cold_start` | `true` if the baseline is missing |
| `drop_ratio`, `churn_ratio` | Exact fractions, or `null` when integrity checks prevent comparison |

- If `allowed=false`, GeoRoute blocks the entire target. Check `reason` before you retry.
- If `overridden=true`, GeoRoute keeps the original reason. Check the cycle result to confirm publication.
- If baseline persistence fails, the target stays committed. GeoRoute reports a failed cycle and leaves `last-success` unchanged.

## Examples

Read the status of both probes. The daemon listens on `127.0.0.1:9090`:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/live
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9090/ready
```

Expected output after a successful cycle:

```text
200
200
```

Read the GeoRoute metrics:

```bash
curl -fsS http://127.0.0.1:9090/metrics | grep -E '^(# (HELP|TYPE) )?georoute_(runs_total|last_success_unixtime|prefixes)'
```

Example output. The values are illustrative:

```text
# HELP georoute_last_success_unixtime Unix timestamp of the last successful run.
# TYPE georoute_last_success_unixtime gauge
georoute_last_success_unixtime{country="ru"} 1.7983728e+09
# HELP georoute_prefixes Number of prefixes in the last aggregated set by family and source.
# TYPE georoute_prefixes gauge
georoute_prefixes{country="ru",family="v4",source="merged"} 8626
# HELP georoute_runs_total Number of full georoute runs by result.
# TYPE georoute_runs_total counter
georoute_runs_total{country="ru",result="success"} 1
```

Request OpenMetrics 1.0. Match the exemplar to the log record by `trace_id`.

```bash
curl -H 'Accept: application/openmetrics-text; version=1.0.0' http://192.0.2.1:9090/metrics
```

Expected excerpt for a failed cycle, including the final line.

```text
georoute_run_duration_seconds_bucket{country="ru",result="error",le="0.5"} 1 # {trace_id="0123456789abcdef0123456789abcdef"} 0.42 1798372800.0
georoute_runs_total{country="ru",result="error"} 1.0 # {trace_id="0123456789abcdef0123456789abcdef"} 1.0 1798372800.0
# EOF
```

Example of a blocked circuit breaker decision with `--log-format=json`:

```json
{"time":"2026-12-27T12:00:00Z","level":"INFO","msg":"circuit breaker decision","run_id":"00000000-0000-4000-8000-000000000001","trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef","country":"ru","target":"frr","instance":"default","family":"ipv4","policy":"aggregate","state_file":"/var/lib/georoute/circuit-breaker/breaker-<HEX>.json","reason":"drop_ratio_exceeded","allowed":false,"overridden":false,"cold_start":false,"drop_ratio":"1/4","churn_ratio":"1/4"}
```

Find circuit breaker trips in the last hour. Run this query in Prometheus:

```promql
sum by (country, target, family, policy, reason) (increase(georoute_circuit_breaker_trips_total[1h]))
```

Scrape the loopback listener from a Prometheus server on the same node:

```yaml
scrape_configs:
  - job_name: georoute
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

## Related documents

- [Circuit breaker contract](circuit-breaker.md): reasons and recovery procedures.
- [Configuration reference](configuration.md): HTTP and logging flags.
- [Operations runbook](runbooks/operations.md): diagnosis of a failed cycle.
