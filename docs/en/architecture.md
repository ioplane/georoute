---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "architecture"
template: "templates/architecture.md"
---

# Multi-source streaming architecture

This document is for contributors who change multi-source ingestion or the merge. It explains how `georoute` merges large external feeds in two passes with bounded memory. After reading it, you can change one stage without breaking a limit or an integrity check.

## Problem statement

Full routing tables, geolocation databases and Validated ROA Payload (VRP) exports are too large to keep in memory. Each source can also change between two reads. The cycle must therefore bound every buffer and prove that both passes read the same bytes.

## Two-pass lifecycle

The SVG shows the complete pipeline: external inputs, pinning, two passes, the shard merge with its oracle, the circuit breaker and one target.

![Two-pass streaming merge pipeline of georoute](../assets/streaming-merge-pipeline.svg)

The Mermaid diagram shows the lifecycle of the sorted runs and shards.

```mermaid
flowchart TD
    Pin["Pin inputs: path, identity, size, time, SHA-256"] --> P1["Pass 1: validate VRPs, aggregate target prefixes, index ASN classes"]
    P1 --> P2["Pass 2: verify digests again and select overlapping rows"]
    P2 --> Mode{"Is --dry-run set?"}
    Mode -->|"No"| Fit{"More than 65536 records?"}
    Mode -->|"Yes"| Replay["Select sorted windows in RAM and replay inputs as needed"]
    Fit -->|"No"| RAM["Sort in memory"]
    Fit -->|"Yes"| Runs["Write up to 256 sorted runs"]
    RAM --> Shard["Cut shards: IPv4, then IPv6"]
    Runs --> Shard
    Replay --> Shard
    Shard --> Oracle{"Does the independent oracle agree?"}
    Oracle -->|"No"| Stop["Stop the cycle"]
    Oracle -->|"Yes"| Fold["Clip covers and fold siblings across shards"]
    Fold --> Check["Verify inputs again and dispatch to one target"]
```

## Snapshot and input pinning

- [The cycle](../../internal/app/streaming.go) validates each file before cache publication.
- The cycle pins geo feeds, MRT, both `bgp.tools` files, the ASN catalog, operator extras, blocklists and VRPs.
- Before parsing starts, the cycle records the identity and digest of each configured local input.
- When RIPE falls back to its cache, the cycle pins the open file identity. It hashes the compressed bytes during decoding.
- Each file has a path, identity, size, modification time and SHA-256 digest.
- Both passes hash the raw bytes supplied to the parser. ZIP reads use private 64 KiB blocks.
- The reader verifies each revisited block before it returns bytes.
- Remote input must match the download or cache digest before publication.
- The cycle reopens files without following symlinks and verifies them again before dispatch.
- A mismatch stops dispatch. The cycle reuses typed API responses without another request.

## Pass 1: indexes

- Pass 1 validates the VRP export and aggregates target prefixes in batches of 8192.
- At 32768 retained slots the filter can admit all rows. The exact merge still decides the winners.
- Catalog selection validates every row. Each CSV record or JSON object has a 64 KiB read window.
- The window includes separators, quoted newlines, keys, strings and decoder read-ahead.
- Blank LF and CRLF lines between CSV records count only toward the stream limit.
- In strict mode, a compact index stores one class byte per known origin for up to 1048576 ASNs.
- Conflicting classes stop ingestion, even for origins outside the target country.
- Explicit selections retain the requested IDs. Batch enrichment and strict IP intelligence also need catalog-only ASNs.
- In strict mode, the cycle rechecks feeds with skipped classifications after target ASN selection.
- Each selection allows up to 131072 ASNs and 131072 additional country associations.

## Pass 2: overlap selection

Target origins from MRT and `bgp.tools` can extend the envelope before pass 2. Pass 2 uses the class index for every overlapping origin, including foreign VPNs.

Two CIDRs intersect exactly when one contains the other:

- Outside the target union, no target observation can win.
- Inside the target union, a disjoint foreign observation cannot compete.
- Pass 2 therefore keeps both covering and more specific foreign claims.

With RPKI enabled, a discarded routable claim with an origin still contributes a prefix and an ASN. The pre-sweep `RPKIDropped` count needs them.

## VRP and DFZ validation

`ParseVRPJSON` and `StreamVRPJSON` share a token decoder with a 128 MiB input limit. The decoder limits each encoded token, each VRP object and the complete metadata object to 64 KiB, including separators.

- The cycle retains overlapping VRPs for routing or drop accounting and validates all other entries.
- Default-free zone (DFZ) filtering keeps each original prefix and origin together until RPKI validation.
- Aggregation follows validation. An invalid origin cannot suppress a valid competing origin.

## Record store and sorted runs

[The store](../../internal/app/shard_store.go) sorts up to 65536 records in memory. Larger inputs use sorted runs of 25-byte records with 16-bit metadata IDs.

### Blocklists

- Pass 2 forwards validated file blocklists directly to the store.
- GeoRoute aggregates each IP intelligence API blocklist separately.
- In multi-source mode, the client reads one item at a time from each page.
- At 131072 buffered prefixes, the cycle aggregates the list. It stops if more than 65536 prefixes remain.
- A covering prefix on a later page can reduce the list before this check.
- Multi-source replay retains up to 65536 prefixes across the aggregated lists.
- Single-source `--source=ipintel` does not use these prefix limits.

### Run files

- Runs use mode `0600` in a private `0700` directory under `--sources-cache-dir`.
- Without a cache directory, the store checks the temporary directory. Linux rejects tmpfs and ramfs.
- Each reader uses 32 KiB. The store allows up to 256 runs and requests `FADV_DONTNEED` on Linux.
- The store checks the file size before and after reading, requires EOF and verifies SHA-256.
- The writer checks cancellation at buffer boundaries and removes partial runs immediately.
- The cycle removes completed runs on success, failure or cancellation.
- With `--dry-run`, the cycle selects sorted windows in RAM and replays verified inputs as needed. It writes no runs.
- Large dry runs trade additional reads for bounded memory.

## Shard merge and oracle

[The merge](../../internal/app/shard_merge.go) processes IPv4 before IPv6.

- After 4096 new rows, the merge cuts at the next distinct start. Active supernets do not advance this counter.
- The VRP index keeps the largest `maxLength` per prefix and ASN. It reuses covering entries across shards.
- The cycle rejects a shard with more than 2500000 distinct active VRP prefix and ASN pairs.
- The cycle also rejects a shard with more than 16384 active non-VRP rows.
- Every intersecting observation, route, VRP and exclusion retains its original length.
- Each shard runs `provenance.Merge` with the independent `O(I log I + P)` oracle.
- Only the shard that contains the original start counts a dropped observation.
- Internal clipping uses unsigned 128-bit coordinates. External IPv4-mapped IPv6 inputs remain invalid.
- The cycle clips verified covers. It folds adjacent siblings across boundaries for each policy and the union.
- A winning block emits no route.

## File target and dispatch

The [profile](benchmarks.md) hashes the merged stream and stages the file target. The [file target](../../internal/app/file_output.go) streams IPv4 through a 32 KiB buffer to a disk file and SHA-256.

- The target syncs and requests page eviction after each 1 MiB window and at the end.
- The hash excludes the final newline. The output includes it.
- After verification, the cycle renames the temporary sibling or copies a private file to stdout.
- Dry runs only compute the hash and keep a five-line sample.
- Other [targets](architecture/overview.md) retain the selected prefixes for dispatch.

## Invariants and limits

| Object | Limit | Effect at the limit |
|---|---:|---|
| Target prefix batch | `8192` prefixes | The cycle aggregates the batch |
| Retained filter slots | `32768` | The filter can admit all rows |
| CSV record or JSON object window | `64 KiB` | The cycle rejects the input |
| ASN class index | `1048576` ASNs | The cycle stops |
| ASN selection | `131072` ASNs and `131072` country associations | The cycle stops |
| VRP input | `128 MiB` | The cycle rejects the export |
| In-memory records of a live run | `65536` | The store writes a sorted run |
| Buffered API blocklist prefixes | `131072`, then `65536` after aggregation | The cycle stops above the second value |
| Sorted runs | `256` | The cycle stops |
| New rows per shard | `4096` | The merge cuts at the next distinct start |
| Active VRP pairs per shard | `2500000` | The cycle rejects the shard |
| Active non-VRP rows per shard | `16384` | The cycle rejects the shard |
| File output window | `1 MiB` | The target syncs and requests page eviction |

## Verification

A dry run needs fresh cache entries for RIR, IPinfo and DB-IP. Check the merge without writing runs or the output file:

```bash
georoute \
  --country=UZ \
  --sources=rir,ipinfo,dbip \
  --ipinfo-token-file=/etc/georoute/ipinfo.token \
  --exclude-special-use \
  --target=file \
  --mode=render \
  --target-output=/var/lib/georoute/uz.txt \
  --dry-run
```

Expected result: exit code `0` and these messages in the log. The example omits the `time` and `run_id` fields.

```text
level=INFO msg="multi-source merge completed" country=uz v4_count=<N> v6_count=<N> rpki_dropped=0 duration=<DURATION>
level=INFO msg="target render summary" country=uz target=file mode=render input_count=<N> candidate_hash=<SHA256>
```

Repeat the command without `--dry-run`. With unchanged inputs, `candidate_hash` stays the same.

Run the merge tests inside the development container:

```bash
go test -race ./internal/app ./internal/provenance
```
