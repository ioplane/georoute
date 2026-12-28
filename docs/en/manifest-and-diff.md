---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "templates/reference.md"
---

# Signed GoBGP and ocserv manifests and CIDR set diffing

This reference is for operators who import GoBGP feeds or compare prefix snapshots. It defines feed signing (`internal/manifest`) and exact CIDR set comparison (`internal/cover/diff.go`). Use it to authenticate a feed before injection and to block an anomalous prefix drop.

## Integrity model

The SVG shows the integrity controls in Zone 2: canonical digest, signed manifest, private secret files and atomic replacement.

![Security trust boundaries of georoute](../assets/threat-model-boundaries.svg)

The Mermaid diagram shows the signing path, the verification path and the drop guard.

```mermaid
flowchart TD
    Feed{"GoBGP feed format"} -->|"v1 / v2-json"| JCS["Single JSON payload in RFC 8785 JCS"]
    Feed -->|"v2-ndjson"| Stream["Canonical NDJSON stream with every LF, including the final LF"]
    JCS --> Digest["SHA-256 digest"]
    Stream --> Digest
    Key["32-byte master key (0600 file)"] --> HKDF["HKDF-SHA-256"]
    Salt["16-byte random salt"] --> HKDF
    HKDF --> MAC["HMAC-SHA-256 over the digest"]
    Digest --> MAC
    MAC --> Manifest["Manifest: sha256, salt, hmacSha256"]
    Manifest --> Verify{"Does --verify-manifest pass?"}
    Verify -->|"No"| Stop["Exit 1: stop the import"]
    Verify -->|"Yes"| Diff["Compare snapshots: --diff-prev and --diff-next"]
    Diff --> Drop{"Is drop_ratio above --max-drop-ratio?"}
    Drop -->|"Yes"| Stop
    Drop -->|"No"| Import["Import the feed"]
```

Verify each feed first. The comparison command does not authenticate manifests.

## Flags

| Flag | Input or output | Limit | Purpose |
|---|---|---|---|
| `--manifest-out` | Output file | — | Writes the manifest for `gobgp-feed` or `ocserv` |
| `--manifest-key-file` | Regular `0600` file | 64 hexadecimal characters and an optional LF | Supplies the master key |
| `--verify-manifest` | Regular file | 4 KiB | Selects the manifest to verify |
| `--verify-feed` | Regular file | GoBGP 32 MiB, ocserv 1 MiB | Selects the artifact to authenticate |
| `--diff-prev`, `--diff-next` | CIDR or Schema v2 | 1 MiB per list, 32 MiB per feed | Select the previous and next snapshots |
| `--max-drop-ratio` | Fraction `num/den` | At most `1/1` | Sets the largest allowed share of removed addresses |

## Sign a GoBGP feed

> **Warning:** Do not overwrite an existing key. A new key invalidates every manifest that the previous key signed. To replace a key, follow [Rotate the manifest key](#rotate-the-manifest-key).

1. Create the first key outside the feed output directory. The command writes 32 random bytes as 64 hexadecimal characters:

   ```bash
   sudo sh -c 'umask 077; set -C; openssl rand -hex 32 > /etc/georoute/manifest.key'
   ```

   `set -C` stops the command if the file exists. In that case, keep the existing key.

2. Check the mode, size and type of the key:

   ```bash
   sudo stat -c '%a %s %F' /etc/georoute/manifest.key
   ```

   Expected output:

   ```text
   600 65 regular file
   ```

3. Render and sign the feed:

   ```bash
   sudo georoute \
     --country=UZ \
     --target=gobgp-feed \
     --mode=render \
     --gobgp-community=64496:201,64496:202 \
     --gobgp-local-pref=200 \
     --gobgp-next-hop=192.0.2.1 \
     --gobgp-exclude-file=/etc/georoute/protected.txt \
     --target-output=/var/lib/georoute/uz-feed.json \
     --manifest-out=/var/lib/georoute/uz-feed.manifest \
     --manifest-key-file=/etc/georoute/manifest.key
   ```

   Expected result: exit code `0`. The output directory contains the feed and the manifest.

Key and path rules:

- `--manifest-key-file` takes precedence over `GEOROUTE_MANIFEST_KEY_HEX`.
- GeoRoute opens the key with `O_NOFOLLOW`. The key must be a regular `0600` file and not a symlink.
- The file must contain 64 hexadecimal characters plus an optional trailing LF.
- Key, feed and manifest paths must resolve to distinct canonical locations. GeoRoute resolves symlinks in parent directories before this check.
- `--dry-run` writes neither the feed nor the manifest.

## Rotate the manifest key

> **Warning:** After the switch, the new key cannot verify older manifests. Verifiers reject new manifests until they receive the new key. Pause the publisher and the import before step 3.

1. Write the new key to a separate file:

   ```bash
   sudo sh -c 'umask 077; set -C; openssl rand -hex 32 > /etc/georoute/manifest.key.new'
   ```

2. Check the new file:

   ```bash
   sudo stat -c '%a %s %F' /etc/georoute/manifest.key.new
   ```

   Expected output:

   ```text
   600 65 regular file
   ```

3. Keep the previous key under an unused name. Replace `YYYY-MM-DD` with the current date:

   ```bash
   sudo ln /etc/georoute/manifest.key /etc/georoute/manifest.key.YYYY-MM-DD
   ```

   Expected result: exit code `0`. `ln` stops if the name exists.

4. Switch to the new key with an atomic rename:

   ```bash
   sudo mv /etc/georoute/manifest.key.new /etc/georoute/manifest.key
   ```

5. Copy the new key to each verifier over a protected channel. Use a separate file and a rename there too.
6. Render and sign the feed again. Then [verify the pair](#verify-a-signed-feed-offline).

   Expected result: exit code `0`. Resume the publisher and the import.

7. Delete the previous key when no manifest needs it.

To roll back before step 7, rename the dated key file to `manifest.key` and sign the feed again.

## Manifest format

The manifest is one RFC 8785 JSON object with exactly three fields:

```json
{"hmacSha256":"<64 lowercase hex characters>","salt":"<32 lowercase hex characters>","sha256":"<64 lowercase hex characters>"}
```

| Field | Content |
|---|---|
| `sha256` | SHA-256 digest of the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) JSON Canonicalization Scheme (JCS) form of the feed (JSON) or the whole stream with LFs (NDJSON) |
| `salt` | 16 bytes from a cryptographically secure random generator, encoded as 32 lowercase hexadecimal characters |
| `hmacSha256` | HMAC-SHA-256 of the 32-byte digest under a key unique to this manifest |

For Schema v1, GeoRoute derives the manifest key with [HKDF-SHA-256](https://www.rfc-editor.org/rfc/rfc5869) and `info = "georoute-gobgp-manifest-v1"`.

GeoRoute rejects floating-point numbers, exponent notation, duplicate keys, invalid UTF-8 and integers outside `[-(2^53 - 1), 2^53 - 1]`.

## Verify a signed feed offline

```bash
sudo georoute \
  --verify-manifest=/var/lib/georoute/uz-feed.manifest \
  --verify-feed=/var/lib/georoute/uz-feed.json \
  --manifest-key-file=/etc/georoute/manifest.key
```

A successful check returns `0`. Authentication failure returns `1`. Invalid startup options return `2`.

## Verify an ocserv profile

Select `--target=ocserv` to verify the exact bytes including the final LF in `georoute-ocserv-manifest-v1`. GeoRoute parses the authenticated profile. It checks each explicitly supplied country and group against line 1.

```bash
sudo georoute \
  --target=ocserv \
  --country=UZ \
  --ocserv-group=uz-split \
  --verify-manifest=/var/lib/georoute-deploy/uz-split.manifest \
  --verify-feed=/var/lib/georoute-deploy/uz-split.conf \
  --manifest-key-file=/etc/georoute/manifest.key
```

## GoBGP Schema v2

For verification, set `--gobgp-schema-version=2` and the publisher format. JSON uses `georoute-gobgp-manifest-v2-json` and NDJSON uses `georoute-gobgp-manifest-v2-ndjson`. After MAC verification, GeoRoute checks the structure, covers, counts and digests against the [specification](specs/gobgp-feed-schema-v2.md).

```bash
georoute --diff-prev=previous.json --diff-next=current.ndjson
```

Compare two v2 feeds in either format. The decimal string `policy_churn` counts addresses that changed policy. Moving `192.0.2.0/24` from `201` to `202` gives `"256"` with unchanged coverage. Two CIDR lists omit this field. A list paired with a feed fails validation.

## Compare CIDR snapshots and enforce a drop ceiling

The command compares two regular CIDR files of up to 1 MiB each. The files can contain `#` comments. The command fails closed if the share of removed addresses exceeds `num/den`:

```bash
georoute \
  --diff-prev=/var/lib/georoute/prev.txt \
  --diff-next=/var/lib/georoute/next.txt \
  --max-drop-ratio=1/10
```

In this example, `prev.txt` contains two prefixes:

```text
192.0.2.0/24
198.51.100.0/24
```

`next.txt` keeps the first prefix, keeps half of the second one and adds a new prefix:

```text
192.0.2.0/24
198.51.100.0/25
203.0.113.0/25
```

Stdout receives one RFC 8785 canonical JSON object:

```json
{"added":["203.0.113.0/25"],"added_addr_count":"128","drop_ratio":"1/4","next_addr_count":"512","prev_addr_count":"512","removed":["198.51.100.128/25"],"removed_addr_count":"128","unchanged_count":"384"}
```

The ratio `1/4` exceeds `1/10`. The command prints the object and then exits with code `1`.

| Field | Content |
|---|---|
| `added`, `removed` | Minimal disjoint CIDR covers of the added and withdrawn address space |
| `prev_addr_count`, `next_addr_count`, `added_addr_count`, `removed_addr_count`, `unchanged_count` | Exact decimal `math/big` integers as strings, with full 128-bit IPv6 precision |
| `drop_ratio` | Exact reduced fraction `removed_addr_count / prev_addr_count`, or `0/1` if `prev` is empty |

## Exit codes

| Code | Meaning | Operator action |
|---:|---|---|
| `0` | The signature is valid, or the drop ratio is within the limit | None |
| `1` | A file, signature, argument or drop limit check failed | Stop the import and read stderr |
| `2` | Artifact paths conflict, or another startup setting is invalid | Correct the configuration |

## Related documents

- [Security threat model](security/threat-model.md)
- [Circuit breaker contract](circuit-breaker.md)
- [Configuration and CLI reference](configuration.md)
