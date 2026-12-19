# Authenticate a GoBGP feed and compare CIDR sets

## Sign and verify

Add `--manifest-out feed.manifest --manifest-key-file /secure/feed.key`
to a `--target gobgp-feed --mode render --target-output feed.json` command.
Use a regular file with mode `0600` containing 64 hex digits (32 random
bytes) and an optional final LF. The file takes precedence over
`GEOROUTE_MANIFEST_KEY_HEX`. Keep the key outside the output directory.
Never pass key material on the command line. Dry runs write neither file.

```console
georoute --verify-manifest feed.manifest --verify-feed feed.json --manifest-key-file /secure/feed.key
```

Verification runs offline. Use regular files up to 32 MiB for the feed and
4 KiB for the manifest. Accept only exit code 0. Each file is replaced
atomically, but the pair can be out of sync after an interrupted write.
Verify the same bytes you consume. A valid tag proves integrity under the
shared key. Enforce freshness separately to prevent replay.

The sidecar contains three lowercase hex strings.

- `sha256` hashes the entire [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785#section-3.2.3)
  canonical JSON payload, including the feed's own prefix checksum.
  Object keys sort by UTF-16 code units. Array order matters. Duplicate
  keys, invalid Unicode, fractional or exponent notation and integers
  outside ±(2^53 − 1) fail validation.
- `salt` holds 16 fresh random bytes.
- `hmacSha256` authenticates the 32 raw digest bytes. Derive a 32-byte
  HMAC key with [HKDF-SHA-256](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1)
  using the decoded master key, decoded salt and ASCII info
  `georoute-gobgp-manifest-v1`.

## Compare lists

```console
georoute --diff-prev previous.txt --diff-next next.txt --max-drop-ratio 1/10
```

Use regular files up to 1 MiB with one network-aligned IPv4 or IPv6 CIDR
per line. Blank lines and `#` comments are allowed. An empty file represents
the empty set. Compare trusted lists only. This command does not verify
a manifest.

Standard output contains one canonical JSON object. The arrays `added`
and `removed` cover exactly the new and lost addresses. Decimal strings
`prev_addr_count`, `next_addr_count`, `added_addr_count`, `removed_addr_count`
and `unchanged_count` count distinct addresses, including the intersection
in the last field. Strings preserve exact IPv6 counts. The reduced fraction
`drop_ratio` divides removed addresses by previous addresses, or equals
`0/1` for an empty baseline. The optional limit is a fraction from zero to
one. Exceeding it returns a nonzero exit code after printing the diff.
Equality passes.

Within each family, aligned CIDRs are nested or disjoint. Subtracting
sorted inclusive intervals leaves exact gaps. Split each gap into aligned
blocks and merge adjacent siblings until none remain. Any larger complete
subtree would contain a sibling pair at its deepest level. Thus each
remaining block is maximal and every exact cover needs at least one
prefix per block. The empty set needs none.
