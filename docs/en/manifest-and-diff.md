---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Signed GoBGP manifests and CIDR set diffing

This guide documents cryptographic GoBGP feed signing (`internal/manifest`) and exact arbitrary-precision CIDR set comparison (`diff.go`). Operators use these tools to authenticate feeds before injection and block anomalous prefix drops.

## Sign a GoBGP feed

Generate a 32-byte random hex key in a mode-`0600` regular file outside the feed output directory, then pass `--manifest-out` and `--manifest-key-file` alongside `--target=gobgp-feed --mode=render`:

```bash
georoute \
  --country=UZ \
  --target=gobgp-feed \
  --mode=render \
  --gobgp-community=64512:201,64512:202 \
  --gobgp-local-pref=200 \
  --gobgp-next-hop=192.0.2.1 \
  --gobgp-exclude-file=/etc/georoute/protected.txt \
  --target-output=/var/lib/georoute/uz-feed.json \
  --manifest-out=/var/lib/georoute/uz-feed.manifest \
  --manifest-key-file=/etc/georoute/manifest.key
```

Key handling rules:

- `--manifest-key-file` takes precedence over `GEOROUTE_MANIFEST_KEY_HEX` and must be a regular `0600` non-symlink file containing 64 hexadecimal characters plus an optional trailing LF.
- Key, feed, and manifest paths must resolve to distinct canonical locations after symlink resolution on parent directories.
- `--dry-run` writes neither the feed nor the manifest.

## Verify a signed feed offline

```bash
georoute \
  --verify-manifest=/var/lib/georoute/uz-feed.manifest \
  --verify-feed=/var/lib/georoute/uz-feed.json \
  --manifest-key-file=/etc/georoute/manifest.key
```

Verification accepts regular files up to 32 MiB for `--verify-feed` and 4 KiB for `--verify-manifest`, and exits `0` only when the envelope and payload pass constant-time MAC verification:

- `sha256` digests the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) JSON Canonicalization Scheme (JCS) representation of the feed. Floating-point numbers, exponent notation, duplicate keys, invalid UTF-8, and integers outside `[-(2^53 - 1), 2^53 - 1]` are rejected.
- `salt` contains 16 CSPRNG bytes encoded as 32 lowercase hex characters.
- `hmacSha256` authenticates the 32-byte digest under a per-manifest key derived with [HKDF-SHA-256](https://www.rfc-editor.org/rfc/rfc5869) (`info = "georoute-gobgp-manifest-v1"`).

## Compare CIDR snapshots and enforce a drop ceiling

Compare two regular CIDR files (up to 1 MiB each, `#` comments allowed) and fail closed if the fraction of removed addresses exceeds `num/den`:

```bash
georoute \
  --diff-prev=/var/lib/georoute/prev.txt \
  --diff-next=/var/lib/georoute/next.txt \
  --max-drop-ratio=1/10
```

Stdout receives one RFC 8785 canonical JSON object containing:

- `added` and `removed`: minimal disjoint CIDR covers of newly added and withdrawn address space.
- `prev_addr_count`, `next_addr_count`, `added_addr_count`, `removed_addr_count`, and `unchanged_count`: exact decimal `math/big` integers (preserving full 128-bit IPv6 precision).
- `drop_ratio`: exact reduced rational `removed_addr_count / prev_addr_count` (`0/1` when `prev` is empty). Exceeding `--max-drop-ratio` exits with status `1` after emitting the diff.
