---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Multi-source streaming architecture

## Snapshot and scope

[The cycle](../../internal/app/streaming.go) validates each file before cache publication.
The cycle pins geo feeds, MRT, both bgp.tools files, the ASN catalog, operator extras, blocklists and VRPs.
Before parsing starts, the cycle records the identity and digest of each configured local input.
When RIPE falls back to its cache, the cycle pins the open file identity and hashes the compressed bytes during decoding.
Each file has a path, identity, size, modification time and SHA-256 digest.
Both passes hash the raw bytes supplied to the parser. ZIP reads use private 64 KiB blocks.
The reader verifies each revisited block before it returns bytes.
Remote input must match the download or cache digest before publication.
The cycle reopens files without following symlinks and verifies them again before dispatch.
A mismatch stops dispatch. The cycle reuses typed API responses without another request.

Pass 1 validates the VRP export and aggregates target prefixes in batches of 8192.
At 32768 retained slots the filter can admit all rows. The exact merge still decides the winners.
Catalog selection validates every row. Each CSV record or JSON object has a 64 KiB read window.
The window includes separators, quoted newlines, keys, strings and decoder read-ahead.
Blank LF and CRLF lines between CSV records count only toward the stream limit.
In strict mode a compact index stores one class byte per known origin for up to 1048576 ASNs.
Conflicting classes stop ingestion even for origins outside the target country.
Explicit selections retain the requested IDs. Batch enrichment and strict IP intelligence also need catalog-only ASNs.
In strict mode the cycle rechecks feeds with skipped classifications after target ASN selection.
Each selection allows up to 131072 ASNs and 131072 additional country associations.
Target origins from MRT and bgp.tools can extend the envelope before pass 2.
Pass 2 uses the class index for every overlapping origin, including foreign VPNs.

Two CIDRs intersect exactly when one contains the other. Outside the target union no target observation
can win. Inside it a disjoint foreign observation cannot compete. Pass 2 therefore keeps both covering
and more specific foreign claims. A discarded routable claim with an origin still contributes a
prefix and ASN for the pre-sweep `RPKIDropped` count when RPKI is enabled.

## Validation and merge

`ParseVRPJSON` and `StreamVRPJSON` share a token decoder with a 128 MiB input limit.
The decoder limits each encoded token, each VRP object and the complete metadata object to 64 KiB including separators.
The cycle retains overlapping VRPs for routing or drop accounting and validates all other entries.
DFZ filtering keeps each original prefix and origin together until RPKI validation.
Aggregation follows validation. An invalid origin cannot suppress a valid competing origin.

[The store](../../internal/app/shard_store.go) sorts up to 65536 records in memory.
Pass 2 forwards validated file blocklists directly to the store.
GeoRoute aggregates each IP intelligence API blocklist separately.
In multi-source mode, the client reads one item at a time from each page.
At 131072 buffered prefixes, the cycle aggregates the list and stops if more than 65536 prefixes remain.
A covering prefix on a later page can reduce the list before this check.
Multi-source replay retains up to 65536 prefixes across the aggregated lists.
Single-source `--source=ipintel` does not use these prefix limits.
Larger store inputs use sorted runs of 25-byte records with 16-bit metadata IDs.
Runs use mode `0600` in a private `0700` directory under `--sources-cache-dir`.
Without a cache directory the store checks the temporary directory. Linux rejects tmpfs and ramfs.
Each reader uses 32 KiB. The store allows up to 256 runs and requests `FADV_DONTNEED` on Linux.
It checks file size before and after reading, requires EOF and verifies SHA-256.
The writer checks cancellation at buffer boundaries and removes partial runs immediately.
The cycle removes completed runs on success, failure or cancellation.
With `--dry-run` the cycle selects sorted windows in RAM and replays verified inputs as needed.
It writes no runs. Large dry runs trade additional reads for bounded memory.

[The merge](../../internal/app/shard_merge.go) processes IPv4 before IPv6.
After 4096 new rows it cuts at the next distinct start. Active supernets do not advance this counter.
The VRP index keeps the largest maxLength per prefix and ASN and reuses covering entries across shards.
The cycle rejects a shard with more than 2500000 distinct active VRP prefix and ASN pairs or 16384 active non-VRP rows.
Every intersecting observation, route, VRP and exclusion retains its original length.
Each shard runs `provenance.Merge` with the independent `O(I log I + P)` oracle.
Only the shard containing the original start counts a dropped observation.
Internal clipping uses unsigned 128-bit coordinates. External IPv4-mapped IPv6 inputs remain invalid.
The cycle clips verified covers and folds adjacent siblings across boundaries for each policy and the union.
A winning block emits no route. The [profile](benchmarks.md) hashes this stream and stages the file target.
The [file target](../../internal/app/file_output.go) streams IPv4 through a 32 KiB buffer to a disk file and SHA-256.
It syncs and requests page eviction after each 1 MiB window and at the end.
The hash excludes the final newline. The output includes it.
After verification the cycle renames the temporary sibling or copies a private file to stdout.
Dry runs only compute the hash and keep a five-line sample.
Other [targets](architecture/overview.md) retain the selected prefixes for dispatch.
