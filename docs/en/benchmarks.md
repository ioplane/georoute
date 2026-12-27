---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "templates/howto.md"
---

# Multi-source cycle benchmark

This guide is for contributors who measure the memory and CPU cost of a multi-source cycle. It shows how to run the cycle profile inside the limits of the service unit. At the end, you have peak memory, phase times and output digests to compare with the recorded results.

[The cycle profile](../../internal/app/bench_multisource_test.go) compares one cold refresh and one warm refresh in each DFZ mode.
The [service unit](../../deploy/systemd/georoute@.service) sets `MemoryHigh=128M`, `MemoryMax=256M`, `CPUQuota=50%` and `TimeoutStartSec=10min`.
The [application](../../internal/app/config.go) defaults to `--run-timeout=5m` per cycle.
The test measures overruns without cancelling at five minutes.

```mermaid
flowchart LR
    Prep["Prepare the image, module volume and BENCH_DIR"] --> Compile["Stage 1: compile app.test outside the measured cgroup"]
    Compile --> Binary["app.test in BENCH_DIR"]
    Binary --> Run["Stage 2: run in a fresh cgroup v2 container"]
    Limits["Limits: 256 MiB max, 128 MiB high, no swap, 0.5 CPU"] --> Run
    Run --> Peaks["Inspect memory.peak, VmHWM, memory.events and phase times"]
    Peaks --> Gate{"Memory at most 128 MiB and each cycle at most 300 s?"}
    Gate -->|"Yes"| Record["Record the SHA, JSON and exit status"]
    Gate -->|"No"| Keep["Keep memory.events and the last phase marker"]
```

## Prerequisites

Use Linux with cgroup v2 and delegated CPU and memory controllers.
Set `DEV_IMAGE` to the local image built from [Containerfile.dev](../../Containerfile.dev).
Use the populated module volume from the [Makefile](../../Makefile).
Set `BENCH_DIR` to an empty, writable, disk-backed directory outside the checkout.
Record the tested commit, local diff, image ID, kernel, CPU, Go version and Podman version.

## Reproduce the budget run

1. From the repository root, compile once outside the measured cgroup. Keep the race detector off for resource measurements.

   ```bash
   podman run --rm --network=none --memory=2g --memory-swap=3g --cpus=1 --pids-limit=256 \
     -v "$PWD:/workspace:ro" -v "$BENCH_DIR:/bench:Z" \
     -v georoute-go-mod-cache:/cache/go-mod:ro -e TMPDIR=/bench \
     "$DEV_IMAGE" go test -p=1 -c -o /bench/app.test ./internal/app
   ```

2. Run the binary in a fresh cgroup. Keep the verbose log and exit status.

   ```bash
   podman run --rm --network=none --memory=256m --memory-swap=256m --cpus=0.5 \
     --cgroup-conf=memory.high=134217728 --pids-limit=256 \
     -v "$BENCH_DIR:/bench:Z" -e TMPDIR=/bench -e GEOROUTE_BENCH_SCALE=systemd256m \
     "$DEV_IMAGE" /bench/app.test -test.v -test.run='^TestSystemdBudgetProfile$' -test.timeout=40m
   ```

For independent peaks, repeat in fresh containers with `-test.run='^TestSystemdBudgetProfile$/^dfz=false$'` and `-test.run='^TestSystemdBudgetProfile$/^dfz=true$'`.

To measure the circuit breaker separately, use `-test.run='^TestSystemdBudgetProfileWithBreaker$'` in a fresh container. The test publishes the file, seeds the baselines and reads them on the next cycle with cold starts forbidden. The same 128 MiB limit applies to both cycles.
Check `memory.max`, `memory.high`, `memory.swap.max` and `cpu.max` inside the cgroup.
Expect a quota/period ratio of 0.5 and these values:

```text
memory.max=268435456
memory.high=134217728
memory.swap.max=0
cpu.max=50000 100000
```

If Podman rejects equal memory and swap limits, replace `--memory-swap=256m` with `--cgroup-conf=memory.swap.max=0`.
Verify the effective limits before comparing results.

After you save the results, remove the test binary:

```bash
rm "$BENCH_DIR/app.test"
```

## Workload and checks

| Setting | `ci` | `systemd256m` | Accepted range |
|---|---:|---:|---:|
| `GEOROUTE_BENCH_GEO_RECORDS` | 64 | 4194304 | 8–8388608 |
| `GEOROUTE_BENCH_VRP_BYTES` | 4096 | 134217728 | 256–134217728 |
| `GEOROUTE_BENCH_MRT_PREFIXES` | 16 | 1048576 | 2–4194304 |

Set `GEOROUTE_BENCH_SCALE` to a column name. Override individual counts with decimal integers.
The smoke test always uses `ci`. The budget test skips an empty scale. The benchmark defaults to `ci`.
Run these commands inside the development container. Set the scale to `ci` for a short diagnostic run.

```bash
go test -p=1 -race -count=1 -v -run='^Test(MultiSourceCycleProfileSmoke|CycleScaleBounds)$' ./internal/app
go test -p=1 -count=1 -v -run='^TestSystemdBudgetProfile$' -timeout=40m ./internal/app
go test -p=1 -run='^$' -bench='^BenchmarkMultiSourceCycle$' -benchmem -benchtime=1x -timeout=40m ./internal/app
go test -p=1 -run='^$' -bench='^BenchmarkVerifySweepOracleScaling$' -benchmem -benchtime=1x ./internal/provenance
```

SplitMix64 (seed 21) places foreign quarters inside IPv4 and IPv6 parents.
The IPinfo reader maps DE to `OT` for target UZ. More specific records restore part of each quarter and exercise invalid origins.
The generator streams gzip files before timing. The size of the VRP JSON includes trailing whitespace after the last complete record.
A local transport supplies six files without network access.
The [provider cache](../../internal/providers/transport.go) downloads all six on the cold cycle and none on the warm cycle.
Both cycles parse the files in the same process. The test checks minimal covers, carve-outs, blocklists, DFZ membership and identical output digests.

## Read the results

Each completed cycle logs JSON. One benchmark operation includes both cycles, validation and forced garbage collection.
Custom metrics average each cache state separately. The benchmark logs JSON for the first pair.
Use `phases.total.wall_ns` for the cycle deadline. The standard `ns/op` covers the whole pair.

| Phase | Work included |
|---|---|
| `ingest` | Initial VRP validation, ASN catalog, RIR delegated records, IPinfo CSV and blocklist |
| `dfz` | MRT TABLE_DUMP_V2 validation and target envelope expansion by ASN |
| `replay` | Second snapshot pass, overlap filtering, sorting and spill |
| `rpki` | Streaming JSON validation and VRP selection |
| `merge` | Shard merge, VRP indexing, origin validation, policies and DFZ, excluding oracle and render time |
| `oracle` | Sum of [verifySweepOracle](../../internal/provenance/merge.go) calls for shards with target intervals |
| `render` | Disk staging with a 32 KiB buffer, batch minimality checks, IPv4 and combined SHA-256 without publication |
| `total` | Elapsed time from ingestion through rendering, including intermediate sampling |

Each phase reports elapsed `wall_ns` and process `cpu_ns` from user plus system time via `getrusage`.
`cpu_ratio` divides total CPU time by elapsed time. Short phases can use less than one CPU timer tick.

- `peak` holds per-field maxima at phase boundaries. `after_gc` samples after `runtime.GC()` with cycle inputs released. Compare retained bytes across cycles.
- `memory.peak` and `memory.current` come from `/sys/fs/cgroup/`. They include all processes and charged file cache.
- `vm_hwm` and `vm_rss` convert process VmHWM and VmRSS from `/proc/self/status` to bytes. Zero means unavailable for missing Linux counters.
- The cgroup and process high-water marks include setup and earlier cycles. Sampling can miss transient Go heap peaks.
- Go reports allocated heap bytes (`heap_alloc`), bytes in active spans (`heap_inuse`) and heap bytes obtained from the system (`heap_sys`).
- `total_alloc`, `mallocs` and `num_gc` count cumulative allocated bytes, allocations and collections. `delta` includes instrumentation, validation and the final forced collection.

### Oracle scaling

[BenchmarkVerifySweepOracleScaling](../../internal/provenance/bench_merge_test.go) measures one oracle call,
including index construction, for `dfz=false` and `dfz=true`.
Each case uses 1k, 5k, 10k, 25k or 100k disjoint IPv6 intervals with one output prefix per interval.
In DFZ mode the announcements cover every output. Compare `ns/op`, `B/op` and `allocs/op` within each mode.

For `I` raw intervals, the oracle sorts two lists of endpoint indices and updates a tournament tree.
The tree selects the winner independently of the merge heap.
Before advancing the cursors, the oracle checks all `P` prefixes in the combined cover,
the four policy covers and the DFZ cover when required. Each cover must contain valid,
canonical prefixes of the expected family in strictly increasing order without overlap.
This takes `O(I log I + P)` time and `O(I)` extra space.
`TestOracleScanAllocations` checks for zero heap allocations during cover validation and the scan.

The [property tests](../../internal/provenance/oracle_test.go) compare the oracle with a brute-force scan.
For up to 64 intervals per family, the tests compare random binary merge trees with brute force
and `Merge` across all four DFZ and VRP combinations. Each tree retains the winning observation
per span until the root produces the combined and per-policy covers.
Run the fuzz target inside the development container.

```bash
go test -p=1 -parallel=1 -run='^$' -fuzz=FuzzMergeAssociativityAndOrderIndependence -fuzztime=30s ./internal/provenance
```

## Decision gates

Use #15 before #16 as the baseline for #16, #32 and #33. Repeat after #38 and #16.
The [streaming profile](architecture.md) requires at least two oracle calls in both modes. Two additional VRPs authorize AS64511 for the first IPv4 and IPv6 announcements within the same JSON size limit.
Keep the same inputs and limits. Attach the SHA, JSON and exit status for each run.

- **#16** requires both `memory.peak` and VmHWM ≤ 128 MiB and each cycle ≤ 300 seconds without an out-of-memory kill.
- **#32** becomes a GA blocker for #22 if the oracle pushes a cycle over 300 seconds at 50% CPU. Check that `total - oracle` fits the deadline. Repeat #15 after #32 before releasing #22.
- If the process dies, capture `memory.events` and the last phase marker before cgroup removal. Missing counters or an incomplete cycle cannot prove compliance. An out-of-memory kill alone cannot attribute a timeout to the oracle.

## Final GA verification for #22 (`v2.2.0`, `systemd256m`)

The tests ran on a Linux host with cgroup v2 (kernel 6.12, AMD EPYC 9374F, Go 1.27.5, Podman 6.1.4).
The limits were `memory.max=256M`, `memory.high=128M`, `memory.swap.max=0` and `cpu.max=50%`.
For the circuit breaker, `seed` creates the baseline and `fail` requires it on the next cycle.

| Test | `dfz` | `memory.peak` (MiB) | `VmHWM` (MiB) | Cycle time (s) | Published IPv4 lines |
|---|---|---:|---:|---|---:|
| `TestSystemdBudgetProfile` | `false` | 36.29 | 29.71 | Cold cache 49.39 | — |
| `TestSystemdBudgetProfile` | `true` | 35.98 | 31.27 | Warm cache 45.88 | — |
| `TestSystemdBudgetProfileWithBreaker` | `false` | 43.51 | 29.57 | `seed` 48.48 / `fail` 57.13 | 1,507,046 |
| `TestSystemdBudgetProfileWithBreaker` | `true` | 43.51 | 30.93 | `seed` 44.80 / `fail` 46.04 | 65,538 |

## Streaming results for #16 (`systemd256m`)

The measurements include streaming output to a temporary file.
On Linux the profile fails if `memory.peak` or `memory.events` is unreadable or empty.
It checks cgroup limits and requires zero `oom` and `oom_kill`.
For the full corpus it checks the recorded digests, VRP count and exact number of invalid origins.
The profile excludes publication, FRR and GoBGP rendering.

Both DFZ modes passed `TestSystemdBudgetProfile` under Linux cgroup v2 (exit code `0` each).
Each row shows wall time per cycle and the highest memory readings across both cycles.

- Host: `Linux 6.12.0-208.112.5.4.el10uek.x86_64`, `AMD EPYC 9374F`, `Go 1.27.5`, `Podman 6.1.4`.
- `Containerfile.dev` image: `fcbf70446b22d0d91532901d30436446b935a5ac29e655707072af2fb1a12335`.
- Limits: `memory.max=268435456`, `memory.high=134217728`, `memory.swap.max=0`, `cpu.max=50000 100000`.
- Corpus: `seed=21`, `geo_records=4194304`, `vrp_bytes=134217728`, `vrps=2235881`, `mrt_prefixes=1048576`.

| `dfz` | Cold cache (s) | Warm cache (s) | `memory.peak` | `VmHWM` | `after_gc.heap_alloc` (B, cold / warm) |
|---|---:|---:|---:|---:|---:|
| `false` | 40.58 | 44.59 | 35303424 B (33.67 MiB) | 30932992 B (29.50 MiB) | 455160 / 509968 |
| `true` | 40.51 | 39.80 | 36352000 B (34.67 MiB) | 40833024 B (38.94 MiB) | 456088 / 511344 |

For each mode, both cycles produced identical counts and the same SHA-256 digest.

| `dfz` | `ipv4` | `ipv6` | `dropped` | `oracle_calls` | `digest` |
|---|---:|---:|---:|---:|---|
| `false` | 1507046 | 1507048 | 1048576 | 1312 | `ae44f3f9ca8abf6ea3651759856abff2e69a7b0975ca23e6094d68feab3f6769` |
| `true` | 65538 | 65538 | 1048576 | 1568 | `f930ac1ed4de5773fd603e3512f396771d6708a4aaa4aed8d7828b89c9ab10ea` |

All `memory.events` counters were zero in both runs
(`low`, `high`, `max`, `oom`, `oom_kill`, `oom_group_kill`).

## Recorded baseline (`d2ca4a6` + benchmark harness)

These measurements predate #38. Only the original harness skipped the oracle for `dfz=true`.

Measured on base commit `d2ca4a6aa8c70389a8c6b27e6b417a1ef1e3d73f` with this benchmark harness (`Containerfile.dev` image `fcbf70446b22d0d91532901d30436446b935a5ac29e655707072af2fb1a12335`, `AMD EPYC 9374F`, `Linux 6.12.0-208.112.5.4.el10uek.x86_64`, `Go 1.27.5`, `Podman 6.1.4`, `cpu.max="50000 100000"` = `0.5 CPU`).

Notes on methodology and environment:

- Each family uses `524,288` sequential parent prefixes (`i / 8`); IPv6 stays inside `2001:db8::/32` (RFC 3849), while IPv4 steps sequentially above `192.0.2.0` because `524,288` distinct IPv4 parents exceed the three `/24` RFC 5737 documentation blocks, and SplitMix64 (`seed=21`) selects the foreign quarter inside each parent. No non-RFC IP or ASN string literals appear in source files.
- `deploy/systemd/georoute@.service` configures `MemoryHigh=128M` and `MemoryMax=256M` without `MemorySwapMax`; passing `--memory-swap=256m` (`memory.swap.max=0`) disables swap during measurement so RSS peaks cannot hide in swap space.
- Because quadratic `verifySweepOracle` (`dfz=false`) projects to multi-hour runtime at `4,194,304` records (`1,572,864` intervals and `> 750,000` output prefixes per family), run `dfz=true` in its own isolated container (`-test.run='^TestSystemdBudgetProfile$/^dfz=true$'`) to measure complete `total - oracle` cycle timing at full `systemd256m` scale.

### 1. Strict `256 MiB` cgroup v2 outcomes (`systemd256m`)

- **Hard `MemoryMax=256M` without `memory.high` throttle (`--memory=256m --memory-swap=256m --cpus=0.5`, `-test.run='^TestSystemdBudgetProfile$/^dfz=false$' -test.timeout=5m`):** Terminated by the Linux cgroup v2 OOM killer during `ingest` with **`exit status 137` (`SIGKILL`)**.
- **With `memory.high=134217728` (`128 MiB`) + `memory.max=268435456` (`256 MiB`) and `-test.timeout=5m`:** Stalled inside `ingest` past `300 s` (`exit status 2`, `panic: test timed out after 5m0s`).

### 2. Full `systemd256m` `dfz=true` isolated container profile (`4,194,304` geo records, `134,217,728 B` VRP JSON [`2,235,881` VRPs], `1,048,576` MRT prefixes, `0.5 CPU`)

Command (`--memory=8g --memory-swap=8g --cpus=0.5`, `-test.run='^TestSystemdBudgetProfile$/^dfz=true$' -test.timeout=10m`, output digest `06af800c573a4ee5b215458467184f6e75d3efd242474baae6c9af63220fd50e`, `753,634` IPv4 + `753,634` IPv6 prefixes, `1,048,576` RPKI-invalid dropped):

| Boundary (`dfz=true`, cold) | `memory.peak` (B) | `VmHWM` (B) | `HeapAlloc` (B) | `HeapInuse` (B) | Dominant retention |
|---|---:|---:|---:|---:|---|
| Pre-ingest | `34,439,168` | `20,471,808` | `3,389,040` | `4,489,216` | Pre-compiled `app.test` baseline |
| `ingest` | `2,106,482,688` | `2,075,439,104` | `1,463,350,208` | `1,474,035,712` | `Snapshot.Observations` (`4,194,305` structs) |
| `dfz` | `2,683,027,456` | `2,647,650,304` | `1,463,350,208` | `1,474,035,712` | `snap.Merge(rib)` `1.25x` reallocation of `Snapshot.Observations` (`+131,072` entries) plus `Snapshot.DFZPrefixes` (`1,048,576` prefixes) |
| `rpki` | `2,694,336,512` | `2,650,927,104` | `1,876,964,136` | `1,889,411,072` | Full-buffer `json.Unmarshal` of `128 MiB` VRP JSON |
| `merge` / `render` | **`3,057,070,080`** | **`3,013,353,472`** | `1,876,964,136` | `1,889,411,072` | **`2.85 GiB` (`22.8x` over `128 MiB`)** |

| Cycle (`dfz=true`, `oracle_calls=0`) | `ingest` (wall / CPU) | `dfz` (wall / CPU) | `rpki` (wall / CPU) | `merge` (wall / CPU) | `render` (wall / CPU) | `total` (wall / CPU) | `delta.total_alloc` / `delta.mallocs` |
|---|---:|---:|---:|---:|---:|---:|---:|
| Cold (`cpu_ratio=0.4999`) | `27.38 s` / `13.67 s` | `7.00 s` / `3.51 s` | `4.71 s` / `2.34 s` | `22.29 s` / `11.13 s` | `0.138 s` / `0.089 s` | **`61.51 s` / `30.75 s`** | `13,844,376,584 B` / `27,490,045` |
| Warm (`cpu_ratio=0.4998`) | `6.73 s` / `3.37 s` | `1.41 s` / `0.71 s` | `4.37 s` / `2.17 s` | `19.02 s` / `9.52 s` | `0.369 s` / `0.169 s` | **`31.90 s` / `15.94 s`** | `13,844,098,280 B` / `27,489,571` |

Note: In the separate `dfz=false` `systemd256m` container run (`--memory=8g --memory-swap=8g --cpus=0.5`, `-test.run='^TestSystemdBudgetProfile$/^dfz=false$'`), `memory.peak` reached `3,079,102,464 B` (`VmHWM = 3,031,638,016 B`) at `oracle_entry` and `verifySweepOracle` exceeded `388 s` (`> 300 s`) before cancellation, whereas `total - oracle` (`dfz=true` above) completes in `61.51 s` cold and `31.90 s` warm.

### 3. Scaled `dfz=false` vs `dfz=true` profile (`16,384` geo records, `16,777,216 B` VRP JSON [`280,766` VRPs], `65,536` MRT prefixes, `0.5 CPU`)

Command (`--memory=4g --memory-swap=4g --cpus=0.5`, `GEOROUTE_BENCH_SCALE=systemd256m`, `GEOROUTE_BENCH_GEO_RECORDS=16384`, `GEOROUTE_BENCH_MRT_PREFIXES=65536`, `GEOROUTE_BENCH_VRP_BYTES=16777216`, `-test.run='^TestSystemdBudgetProfile$' -test.timeout=5m`; single container, so `memory.peak` accumulates monotonically across subtests):

| Mode & cache | `ingest` | `dfz` | `rpki` | `merge` | `oracle` | `render` | `total` (wall / CPU) | `delta.mallocs` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `dfz=false`, cold | `81.8 ms` | `171.9 ms` | `840.1 ms` | `99.5 ms` | **`9,163.5 ms`** | `2.09 ms` | `10.36 s` / `5.15 s` | `961,046` |
| `dfz=false`, warm | `11.8 ms` | `91.1 ms` | `884.2 ms` | `126.0 ms` | **`9,309.8 ms`** | `1.17 ms` | `10.43 s` / `5.22 s` | `960,545` |
| `dfz=true`, cold | `71.4 ms` | `93.4 ms` | `806.2 ms` | `183.0 ms` | `0 ms` | `0.76 ms` | `1.16 s` / `0.55 s` | `968,467` |
| `dfz=true`, warm | `12.7 ms` | `87.0 ms` | `719.7 ms` | `182.2 ms` | `0 ms` | `0.92 ms` | `1.00 s` / `0.50 s` | `968,149` |

### 4. `BenchmarkVerifySweepOracleScaling` before #32 (`0.5 CPU`, `0 B/op`, `0 allocs/op`)

| Disjoint intervals | Wall time per call (`0.5 CPU`) | Empirical scaling vs `1,000` |
|---:|---:|---:|
| `1,000` | `56.52 ms` (`56,524,387 ns/op`) | `1.00x` |
| `5,000` | `1.399 s` (`1,399,060,730 ns/op`) | `24.75x` (`~5^2`) |
| `10,000` | `4.210 s` (`4,209,552,202 ns/op`) | `74.47x` |
| `25,000` | `20.398 s` (`20,398,364,638 ns/op`) | `360.88x` |

**Gate outcome:** Both `#16` (`2.85–2.87 GiB` -> `<= 128 MiB` streaming ingestion) and `#32` (`> 388 s` quadratic `verifySweepOracle` while `total - oracle` is `61.51 s` cold / `31.90 s` warm -> subquadratic `O((P + I) log I)`) are confirmed mandatory `v2.2.0` blockers before `#22`.
