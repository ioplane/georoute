# Security Policy

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.** Report vulnerabilities privately through one of these channels:

1. **Preferred:** open a [GitHub Private Security Advisory](https://github.com/ioplane/georoute/security/advisories/new).
2. **Alternative:** contact the maintainer listed in [MAINTAINERS.md](MAINTAINERS.md).

Include in your report:

1. Affected `georoute` version or commit SHA and execution mode (`frr`, `gobgp-feed`, `iosxe`, `file`, `ripe`, or `ipintel`).
2. Minimal reproduction steps or input fixture.
3. Security impact (route injection, default-route leak, credential disclosure, or denial of service).

We acknowledge reports within **3 business days** and publish a remediation plan within **10 business days** for high-severity findings.

## Supported versions

| Version | Status |
|---|---|
| `2.x` | Supported |
| `1.x` | End of life — upgrade to `2.x` |

## Scope and defensive controls

In scope:

- `georoute` Go packages (`main`, `internal/cover`, `internal/ipintel`, `internal/manifest`, `internal/repoquality`, `ci`).
- Bundled deployment artifacts (`Containerfile`, `deploy/systemd/*`, `deploy/nftables/pbr.nft`, `.github/workflows/*`).

Built-in controls:

- **Strict input caps and `/0` guards:** HTTP bodies (32 MiB RIPE, 4 MiB IP intelligence), gzip cache decompression (32 MiB + CRC32 verification), extras/exclusion lists (1 MiB), and `bgp.tools` streams are size-capped and reject `/0` default routes, unmasked host bits, and IPv4-mapped IPv6 prefixes.
- **Symlink and permission enforcement:** Secret files (`--ipintel-token-file`, `--manifest-key-file`, `--iosxe-ssh-key-file`) require regular mode-`0600` files opened with `O_NOFOLLOW`, and key buffers are zeroized after use.
- **Minimal debug surface:** `/debug/pprof/` is disabled by default and requires explicit `--enable-pprof`.
- **Authenticated artifacts:** GoBGP JSON feeds support RFC 8785 canonicalization and HKDF-SHA-256 + HMAC-SHA-256 manifests (`georoute-gobgp-manifest-v1`).

See [docs/en/security/threat-model.md](docs/en/security/threat-model.md) for the complete threat model.
