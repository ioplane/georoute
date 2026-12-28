---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "architecture"
template: "templates/architecture.md"
---

# Circuit breaker contract

This document is for operators who enable the circuit breaker and contributors who change it. It defines the thresholds, the committed baseline and the failure behavior. After reading it, you can enable the breaker, interpret a trip and recover safely.

## Problem statement

A source can return a valid but incomplete snapshot. Such a snapshot passes all format checks, and the target then loses correct prefixes.

The circuit breaker blocks a target update when the new prefix cover differs too much from the last committed cover. The committed cover is the baseline. The breaker compares exact address sets separately for each country, target, instance, address family, and policy.

## State model

The diagram shows the states of one target. They describe behavior between cycles. GeoRoute stores only the baseline files.

```mermaid
stateDiagram-v2
    state "Normal: the target accepts updates" as Normal
    state "Tripped: target and baseline stay unchanged" as Tripped
    state "Override: one oneshot run" as Override
    [*] --> Normal: Cold start with seed
    [*] --> Tripped: Cold start with fail
    Normal --> Normal: All keys within limits, commit and refresh baselines
    Normal --> Tripped: At least one active key is blocked
    Tripped --> Tripped: The next candidate is blocked
    Tripped --> Normal: The next candidate is within limits
    Tripped --> Override: The operator accepts a verified change
    Override --> Normal: Commit succeeds and baselines are written
    Override --> Tripped: Integrity error or empty target
```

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
- Enable `--circuit-breaker` before setting any subordinate flag or environment variable, even to its default.
- GeoRoute rejects an empty state path, a negative age and any cold start mode except `fail` or `seed`.
- A positive `--refresh-interval` forbids `--circuit-breaker-override`. Invalid settings cause exit code `2` before locking or fetching.
- Keep the state directory separate from cache directories, lock files, keys and output files.
- Keep the RIPE cache file and its temporary files outside the state directory. A symlink followed by `..` can place them in different directories. GeoRoute checks the temporary directory and the physical parent of `--cache-file` before fetching. If the file itself is a symlink, `Rename` replaces the link in that parent directory.

This command evaluates the active keys and changes no target or baseline:

```bash
sudo georoute \
  --country=UZ \
  --target=frr \
  --circuit-breaker \
  --circuit-breaker-max-drop-ratio=1/10 \
  --circuit-breaker-max-churn-ratio=1/5 \
  --circuit-breaker-max-baseline-age=168h \
  --dry-run
```

Expected result: exit code `0` if all active keys pass, or `1` if a key is blocked.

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

If a valid IPIntel snapshot contains only `block` records, GeoRoute evaluates the active keys with empty covers. Each intact baseline triggers an `empty_next` decision and increments the trip counter. An override cannot publish an empty target.

## Comparison points

The runtime compares the cover that the target is about to publish, not the source cover.

| Target | Compared cover | Position | Commit point |
|---|---|---|---|
| `frr` | `v4Agg` and `v6Agg` | Before the `nftables` update and before FRR | `frr.Apply` returns success, including an unchanged `frr.conf` |
| `gobgp-feed` | IPv4 and IPv6 covers of the feed | After `--gobgp-family` and after `--gobgp-exclude-file` | The feed is written, and the manifest too if `--manifest-out` is set |
| `file` | Published IPv4 cover | Before publication | The file is replaced and verified, or the write to stdout completes |
| `iosxe` | Managed prefixes after exclusions | Before `ApplyOverSSH` | `ApplyOverSSH` returns success with its postcheck, or the output is written in `render` mode |
| `ocserv` | `route =` cover in each selected family | After special-use, operator, management and block exclusions | After writing stdout or publishing the profile and optional manifest |

The `file` target creates IPv4 keys only. For `iosxe`, `--iosxe-family` selects `ipv4` (default), `ipv6` or both keys (`all`). The breaker checks prefixes after subtracting management networks, the SSH IP address and entries from `--iosxe-exclude-file`. SSH apply supports IPv4 only.

For multi-source `file` output, GeoRoute compares the aggregate and each selected policy with their baselines in bounded batches. It streams the candidate baselines to private temporary files and unlinks them as soon as they open. Each encoded baseline must fit in 32 MiB. GeoRoute publishes the baselines only after the output succeeds. A dry run checks the same limits without staging or publishing baselines.

For an unsigned output file, GeoRoute checks cancellation after syncing the temporary file and before `Rename`. If the cycle is cancelled at this point, GeoRoute removes the temporary file and keeps the previous output and baselines.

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
| `cycle_id` | Random identifier shared by all writes in one cycle. Legacy files omit it |
| `prefixes` | Non-empty sorted minimal CIDR cover of one family |
| `addr_count` | Number of covered addresses as a decimal string |
| `cover_sha256` | SHA-256 digest of the prefixes, one per line, joined with LF and without a trailing LF |

The parser recomputes the count and the digest, checks the minimal cover, and compares the key with the expected key. It accepts only the exact canonical bytes and at most 32 MiB. Unknown fields, duplicate names, and extra whitespace are rejected.

`cover_sha256` detects accidental damage. It is not a signature: a user with write access to the directory can create a valid baseline. Keep the directory at mode `0700` and the files at mode `0600`, owned by the service user.

### GoBGP Schema v2

Each publication gets a fresh `cycle_id` even when `recorded_at` matches. For [Schema v2](specs/gobgp-feed-schema-v2.md), the log field `policy_churn` counts addresses that changed policy as a decimal string. GeoRoute requires complete, disjoint covers from one cycle. If the check fails, on cold start or with the breaker disabled, the log gives the reason for omitting the field. Publishing an empty group with `--circuit-breaker-override` can leave an earlier baseline in place. Per-policy thresholds operate independently of this count.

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
5. Write each baseline to a private temporary file. Sync the file, rename it, then sync the parent directory.

At startup, GeoRoute records the identity of the state directory or its nearest existing ancestor. Before the first `seed`, the cache may create missing intermediate directories under that ancestor. GeoRoute rejects a replacement ancestor or a new symlink in the missing path. It creates the state directory only after the target commit. During the first `seed`, GeoRoute checks the original ancestor before creating the directory and after each baseline write.

If the first `seed` fails after directory creation, the daemon retries only if both the new directory and the original ancestor retain their identities. It stops checking the ancestor only after all baseline writes and the final ancestor check succeed.

GeoRoute checks that the service user owns the `0700` state directory. It reads and replaces baselines through the same open directory handle. GeoRoute verifies the configured path after each `SyncParent` and before staging `last-success`. It checks the path again after syncing the temporary marker, immediately before `Rename`. A mismatch fails the cycle and leaves `last-success` unchanged.

A successful cycle also refreshes unchanged baselines. Each baseline age comes from the timestamp in the visible file.

GeoRoute rejects a completely empty target even with an override. It never stores an empty cover. If an override commits an empty candidate, the previous baseline stays in place. The next empty candidate trips again, and returning prefixes are compared with the last non-empty cover.

### Failure and crash recovery

| Event | State afterwards | Next run |
|---|---|---|
| The target commit fails | Old baseline | Compares with the last committed cover |
| The process stops between the commit and the baseline write | New target, old baseline | Compares with the old baseline. The same candidate passes the same drop and churn limits again, unless `--circuit-breaker-max-baseline-age` expired during the outage (`stale_baseline`). |
| The process stops between two baseline writes | Mix of new and old baselines | Each key is evaluated independently against its own file |
| A baseline write fails before `Rename` | The target stays committed. The previous baseline, if any, stays in place. | Check the write error and retry. |
| `SyncParent` fails after `Rename` | The new baseline may already be visible. Directory entry durability is unconfirmed. | Check the visible baseline against the committed target before retrying. |

After either baseline write error, GeoRoute reports a failed cycle, keeps the committed target and leaves `last-success` unchanged. A oneshot run exits with status `1`.

If an old baseline remains after an interrupted override, review the trip before repeating `--circuit-breaker-override`. If no baseline exists, the cold start mode applies again.

### Dry run

`--dry-run` reads the baselines and evaluates all active keys. It logs the decision and exits with status `1` if a key is blocked. It creates no directory, writes no baseline, and does not touch the target.

## Operator procedures

### Create the first baselines

1. Run `georoute` with `--circuit-breaker`, `--circuit-breaker-cold-start=seed`, and `--dry-run`:

   ```bash
   sudo georoute \
     --country=UZ \
     --target=frr \
     --circuit-breaker \
     --circuit-breaker-cold-start=seed \
     --dry-run
   ```

2. Check the prefix counts in the log.
3. Repeat the run without `--dry-run`. The state directory then contains one file per active key.
4. Return `--circuit-breaker-cold-start` to `fail`.

### Accept a verified change

> [!WARNING]
> A permanent override disables the breaker. Do not store `GEOROUTE_CIRCUIT_BREAKER_OVERRIDE` in an `EnvironmentFile`, and do not combine the flag with `--refresh-interval`. Use it for one oneshot run.

1. Read the `reason`, `drop_ratio`, and `churn_ratio` values in the log.
2. Confirm the change with an independent source.
3. Run `georoute` once with `--circuit-breaker-override`:

   ```bash
   sudo georoute \
     --country=UZ \
     --target=frr \
     --circuit-breaker \
     --circuit-breaker-override
   ```

   Expected result: the log contains `overridden=true` and the original reason.

### Recover from a damaged baseline

The override does not bypass `corrupt_baseline` or `family_mismatch`.

1. Move the file named in the `state_file` log field out of the state directory.
2. Find the cause of the damage.
3. Create a new baseline with the cold start procedure.

Use the same procedure to retire a key, for example when a country stops publishing one family.

## Observability

The metric has five labels:

```text
georoute_circuit_breaker_trips_total{country,target,family,policy,reason}
```

One blocked IPv4 update produces this sample:

```text
georoute_circuit_breaker_trips_total{country="uz",family="ipv4",policy="aggregate",reason="drop_ratio_exceeded",target="frr"} 1
```

GeoRoute logs oneshot override trips as structured `slog` records and counts them in-process. Prometheus can scrape metrics over HTTP only in daemon mode.

- The counter increases once per tripped key and cycle, including overridden trips.
- `reason` uses the closed set from the table above. The value `none` is never exported.
- `country` is lowercase, as in the other `georoute_*` metrics.
- `family` is `ipv4` or `ipv6`. This differs from `georoute_prefixes`, which uses `v4` and `v6`.
- One process exports at most 56 series: 2 families, 4 policies, and 7 reasons.

Each evaluated key also writes one log record. The record contains the five key components, `state_file`, `reason`, `allowed`, `overridden`, `cold_start`, `drop_ratio`, and `churn_ratio`.

The example shows a candidate that lost 128 of 512 addresses. It omits the `time` and `run_id` fields:

```text
level=INFO msg="circuit breaker decision" country=uz target=frr instance=default family=ipv4 policy=aggregate state_file=/var/lib/georoute/circuit-breaker/breaker-<HEX>.json reason=drop_ratio_exceeded allowed=false overridden=false cold_start=false drop_ratio=1/4 churn_ratio=1/4
```

## Limitations

- Each commit moves the baseline. A sequence of small drops below the limit is not detected as one large drop.
- A cold start in `seed` mode trusts the first candidate. The breaker cannot detect a family that is already missing on that run.
- The breaker compares with the last recorded commit. It does not read the live state of FRR, `nftables`, or a router.

## Component boundaries

| Part | Status |
|---|---|
| Key, baseline format, and evaluator | Implemented in [internal/cover/breaker.go](../../internal/cover/breaker.go) |
| CLI flags, state files, target integration, and metric | Implemented for `frr`, `gobgp-feed`, `file`, `ocserv` and `iosxe` |
| `ocserv` target | [Adapter](../../internal/app/ocserv.go) preserves inactive family baselines |

## Verification

Run this command inside the development container:

```bash
go test -race ./internal/cover ./internal/app ./internal/telemetry
```

Expected result: the command exits with code `0`.

## Related documents

- [Signed GoBGP manifests and CIDR set diffing](manifest-and-diff.md) describes the offline comparison of two CIDR files.
- [Configuration and CLI reference](configuration.md)
- [Security threat model](security/threat-model.md)
