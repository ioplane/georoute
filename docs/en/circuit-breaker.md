---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Circuit breaker contract

The circuit breaker blocks a target update when the new prefix cover differs too much from the last committed cover. It compares exact address sets separately for each country, target, instance, address family, and policy.

## Implementation status

| Part | Status |
|---|---|
| Key, baseline format, and evaluator | Implemented in [internal/cover/breaker.go](../../internal/cover/breaker.go) |
| CLI flags, state files, target integration, and metric | Specified here, not implemented in the binary |
| `ocserv` target | Reserved in the key vocabulary, no target adapter exists |

Until the runtime integration is merged, the binary rejects the flags below with exit code `2`. It ignores the matching environment variables without a message, so setting them does not enable protection.

## CLI flags and environment variables

| Flag | Environment variable | Default | Purpose |
|---|---|---|---|
| `--circuit-breaker` | `GEOROUTE_CIRCUIT_BREAKER` | `false` | Enable the guard for the selected target. |
| `--circuit-breaker-state-dir` | `GEOROUTE_CIRCUIT_BREAKER_STATE_DIR` | `/var/lib/georoute/circuit-breaker` | Directory with one baseline file per key. |
| `--circuit-breaker-max-drop-ratio` | `GEOROUTE_CIRCUIT_BREAKER_MAX_DROP_RATIO` | `1/10` | Largest allowed share of removed addresses, within `[0, 1]`. |
| `--circuit-breaker-max-churn-ratio` | `GEOROUTE_CIRCUIT_BREAKER_MAX_CHURN_RATIO` | `""` | Largest allowed share of changed addresses. Empty disables this limit. |
| `--circuit-breaker-max-baseline-age` | `GEOROUTE_CIRCUIT_BREAKER_MAX_BASELINE_AGE` | `0` | Largest allowed baseline age. `0` disables this limit. |
| `--circuit-breaker-cold-start` | `GEOROUTE_CIRCUIT_BREAKER_COLD_START` | `fail` | Behavior without a baseline: `seed` or `fail`. |
| `--circuit-breaker-override` | `GEOROUTE_CIRCUIT_BREAKER_OVERRIDE` | `false` | Commit a tripped candidate and keep the trip reason in logs and metrics. |

Startup rules:

- Ratios use the `num/den` form of `--max-drop-ratio`. Decimal fractions such as `0.1` are rejected.
- An invalid value stops the process before the first fetch. The process never replaces it with a default.
- A `--circuit-breaker-*` flag without `--circuit-breaker` is a startup error.

### Separation from `--force`

`--force` keeps its single meaning: apply the FRR update even when the rendered block matches `frr.conf`. It never bypasses the circuit breaker. `--circuit-breaker-override` never forces an unchanged FRR update.

## State key

Each baseline belongs to one five-part key:

| Component | Allowed values |
|---|---|
| `country` | Two uppercase ASCII letters. `OT` and `ZZ` are rejected. |
| `target` | `frr`, `gobgp-feed`, `file`, `iosxe`, `ocserv` |
| `instance` | RFC 1123 label of 1 to 63 lowercase characters. The default is `default`. |
| `family` | `ipv4`, `ipv6` |
| `policy` | `aggregate`, `201`, `202`, `203` |

The canonical key string joins a version prefix and the five components with `/`:

```text
georoute-circuit-breaker-v1/UZ/frr/default/ipv4/aggregate
```

The file name is `breaker-<hex>.json`, where `<hex>` is the SHA-256 digest of the canonical key string. No flag sets the instance, so the runtime uses `default`. If two processes serve the same country and target on one host, give each process its own state directory.

### Active keys

The runtime evaluates a key if its baseline exists or its candidate is non-empty. A key without a baseline and without prefixes is inactive, for example `ipv6` in a country without IPv6 space.

- The `aggregate` key is evaluated for every target and every published family.
- The `201`, `202`, and `203` keys are evaluated when the source pipeline yields per-policy covers.
- The per-policy keys detect a policy migration that leaves the aggregate cover unchanged.

## Comparison points

The runtime compares the cover that the target is about to publish, not the source cover.

| Target | Compared cover | Position | Commit point |
|---|---|---|---|
| `frr` | `v4Agg` and `v6Agg` | Before the `nftables` update and before FRR | `frr.Apply` returns success, including an unchanged `frr.conf` |
| `gobgp-feed` | IPv4 and IPv6 covers of the feed | After `--gobgp-family` and after `--gobgp-exclude-file` | The feed is written, and the manifest too if `--manifest-out` is set |
| `file` | Published cover per family | Before the output write | The output is written |
| `iosxe` | Managed prefixes after exclusions | Before `ApplyOverSSH` | `ApplyOverSSH` returns success with its postcheck, or the output is written in `render` mode |
| `ocserv` | `route =` cover | After the RFC 6890 subtraction | The configuration is written and accepted by the service |

The current `file` and `iosxe` targets publish IPv4 only. The runtime does not create `ipv6` keys for them.

## Set-theoretic formulas

`A` is the committed cover and `B` is the candidate cover of one key. Both are sets of addresses, so a different CIDR partition of the same addresses gives a zero difference. The ratios are exact rational numbers:

```math
\mathrm{drop}(A,B) = \frac{|A \setminus B|}{|A|} \in \mathbb{Q}, \qquad
\mathrm{churn}(A,B) = \frac{|A \triangle B|}{|A|} = \frac{|A \setminus B| + |B \setminus A|}{|A|} \in \mathbb{Q}
```

- The baseline is never empty, so `|A| > 0`.
- A limit is inclusive. The breaker trips only if the ratio is greater than the limit.
- The evaluator uses `math/big` integers and rationals. It never converts a ratio to a floating-point number.
- A cardinality comparison is not sufficient. Replacing `192.0.2.0/24` with `198.51.100.0/24` keeps 256 addresses, but the drop ratio is `1/1`.

## Evaluation order and reasons

The first matching row determines the verdict.

| Order | Condition | Reason | Override |
|---|---|---|---|
| 1 | The candidate or the baseline has the wrong address family | `family_mismatch` | No |
| 1 | The baseline is damaged or belongs to another key | `corrupt_baseline` | No |
| 2 | The candidate is empty | `empty_next` | Yes |
| 3 | No baseline exists and the mode is `fail` | `cold_start` | Yes |
| 4 | The baseline is older than the age limit or is dated in the future | `stale_baseline` | Yes |
| 5 | The drop ratio exceeds its limit | `drop_ratio_exceeded` | Yes |
| 6 | The churn ratio exceeds its limit | `churn_ratio_exceeded` | Yes |

Both conditions of order 1 are integrity errors. The candidate is checked before the baseline. An age limit of `0` disables order 4 completely, including the check for a future timestamp.

The runtime evaluates all active keys before the first target write. One blocked key blocks the whole target for that cycle. The process then exits with status `1`, or a daemon waits for the next tick. The `last-success` marker does not advance.

## Baseline format

A baseline file is one RFC 8785 (JCS) JSON object without a trailing newline:

```json
{"addr_count":"512","country":"UZ","cover_sha256":"49689aba2503636ea6d75673dad87ec0cc93a5cb23b8e7c4101c2a52898b743f","family":"ipv4","instance":"default","policy":"aggregate","prefixes":["192.0.2.0/24","198.51.100.0/24"],"recorded_at":"2026-12-27T12:00:00Z","schema_version":1,"target":"frr"}
```

| Field | Content |
|---|---|
| `schema_version` | Integer `1` |
| `country`, `target`, `instance`, `family`, `policy` | The five key components |
| `recorded_at` | Commit time in RFC 3339 format, UTC, whole seconds |
| `prefixes` | Non-empty sorted minimal CIDR cover of one family |
| `addr_count` | Number of covered addresses as a decimal string |
| `cover_sha256` | SHA-256 digest of the prefixes, one per line, joined with LF and without a trailing LF |

The parser recomputes the count and the digest, checks the minimal cover, and compares the key with the expected key. It accepts only the exact canonical bytes and at most 32 MiB. Unknown fields, duplicate names, and extra whitespace are rejected.

`cover_sha256` detects accidental damage. It is not a signature: a user with write access to the directory can create a valid baseline. Keep the directory at mode `0700` and the files at mode `0600`, owned by the service user.

## Persistence protocol

The runtime writes a baseline only after the target commit succeeds.

```mermaid
sequenceDiagram
    participant R as georoute
    participant S as State directory
    participant T as Target
    R->>S: Read the baselines of all active keys
    R->>R: Evaluate all active keys
    alt A key is blocked
        R->>R: Log, count the trip, and stop the cycle
    else All keys are allowed
        R->>T: Commit the candidate
        T-->>R: Success
        R->>S: Write one baseline per non-empty key
    end
```

1. Hold the per-country `--lock-file` lock for the whole cycle.
2. Read each baseline as a bounded regular file without following symlinks.
3. Evaluate all active keys.
4. Commit the candidate to the target.
5. Write each baseline with `CreateTemp`, `Sync`, and `Rename`.

A successful cycle without changes also writes the baselines. The baseline age therefore measures the time since the last successful cycle.

An empty cover is never stored. If an override commits an empty candidate, the previous baseline stays in place. The next empty candidate trips again, and returning prefixes are compared with the last non-empty cover.

### Failure and crash recovery

| Event | State afterwards | Next run |
|---|---|---|
| The target commit fails | Old baseline | Compares with the last committed cover |
| The process stops between the commit and the baseline write | New target, old baseline | Compares with the old baseline. The same candidate passes the same drop and churn limits again, unless `--circuit-breaker-max-baseline-age` expired during the outage (`stale_baseline`). |
| The process stops between two baseline writes | Mix of new and old baselines | Each key is evaluated independently against its own file |
| A baseline write fails after the commit | New target, old baseline | The cycle reports an error and exits with status `1`. The target is not rolled back. |

If the interrupted commit used `--circuit-breaker-override`, the old baseline trips again. Repeat the override. If the interrupted commit was a cold start, the cold start mode applies again.

### Dry run

`--dry-run` reads the baselines and evaluates all active keys. It logs the decision and exits with status `1` if a key is blocked. It creates no directory, writes no baseline, and does not touch the target.

## Operator procedures

### Create the first baselines

1. Run `georoute` with `--circuit-breaker`, `--circuit-breaker-cold-start=seed`, and `--dry-run`.
2. Check the prefix counts in the log.
3. Repeat the run without `--dry-run`. The state directory then contains one file per active key.
4. Return `--circuit-breaker-cold-start` to `fail`.

### Accept a verified change

> [!WARNING]
> A permanent override disables the breaker. Do not store `GEOROUTE_CIRCUIT_BREAKER_OVERRIDE` in an `EnvironmentFile`, and do not combine the flag with `--refresh-interval`. Use it for one oneshot run.

1. Read the `reason`, `drop_ratio`, and `churn_ratio` values in the log.
2. Confirm the change with an independent source.
3. Run `georoute` once with `--circuit-breaker-override`. The log contains `overridden=true` and the original reason.

### Recover from a damaged baseline

The override does not bypass `corrupt_baseline` or `family_mismatch`.

1. Move the file named in the `state_file` log field out of the state directory.
2. Find the cause of the damage.
3. Create a new baseline with the cold start procedure.

Use the same procedure to retire a key, for example when a country stops publishing one family.

## Observability

```text
georoute_circuit_breaker_trips_total{country,target,family,policy,reason}
```

- The counter increases once per tripped key and cycle, including overridden trips.
- `reason` uses the closed set from the table above. The value `none` is never exported.
- `country` is lowercase, as in the other `georoute_*` metrics.
- `family` is `ipv4` or `ipv6`. This differs from `georoute_prefixes`, which uses `v4` and `v6`.
- One process exports at most 56 series: 2 families, 4 policies, and 7 reasons.

Each evaluated key also writes one log record. The record contains the five key components, `state_file`, `reason`, `allowed`, `overridden`, `cold_start`, `drop_ratio`, and `churn_ratio`.

## Limitations

- Each commit moves the baseline. A sequence of small drops below the limit is not detected as one large drop.
- A cold start in `seed` mode trusts the first candidate. The breaker cannot detect a family that is already missing on that run.
- The breaker compares with the last recorded commit. It does not read the live state of FRR, `nftables`, or a router.

Offline comparison of two CIDR files is described in [manifest-and-diff.md](manifest-and-diff.md).
