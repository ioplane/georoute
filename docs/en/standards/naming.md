---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Naming standard

This contract defines how files, packages, CLI flags, routing objects, branches, and decision records are named in `github.com/ioplane/georoute`. Every rule pairs with a deterministic check.

## Artifact naming table

| Artifact kind | Pattern | Example | Enforcing check |
|---|---|---|---|
| Go module path | `github.com/ioplane/georoute` | `github.com/ioplane/georoute/internal/cover` | `go vet ./...` |
| Go package directory | lowercase single noun, no underscores | `internal/ipintel`, `internal/frr` | `golangci-lint run ./...` + `no-generic-package-name` |
| CLI flag | lowercase `kebab-case` | `--frr-reload-mode`, `--gobgp-exclude-file` | `RegisterMainFlags` + unit tests |
| Environment variable | `GEOROUTE_` + uppercase `SNAKE_CASE` of CLI flag | `GEOROUTE_FRR_RELOAD_MODE` | `FlagEnvName` in `internal/app/env.go` |
| FRR route-map (derived) | `MARK-<CC>-EXIT` | `MARK-UZ-EXIT` | `TestApplyDefaults` + `frrName` regex |
| FRR marker pair (derived) | `  ! BEGIN-<CC>-FEED-V{4,6}` / `  ! END-<CC>-FEED-V{4,6}` | `  ! BEGIN-RU-FEED-V4` | `TestMarkers` + `cutStrictMarkerBlock` |
| `nftables` interval sets | `<cc>_v4`, `<cc>_v6` in `inet pbr` | `uz_v4`, `uz_v6` | `nftIdentPattern` + `v4 != v6` startup check |
| Cisco IOS XE objects | `PL-GEOROUTE-<CC>-V4`, `RM-GEOROUTE-<CC>-OUT` | `PL-GEOROUTE-RU-V4` | `iosxeIdentPattern` startup check |
| Prometheus metric series | `georoute_<subsystem>_<unit>` | `georoute_frr_reload_duration_seconds` | `TestMetrics_NewRegistersAll` |
| Documentation path | `docs/{en,ru}/<category>/<kebab-slug>.md` | `docs/en/security/threat-model.md` | `go run ./cmd/repoquality` |
| ADR file | `docs/{en,ru}/adr/NNNN-<kebab-slug>.md` | `docs/en/adr/0002-separate-bgp-origin-from-nftables-pbr.md` | `docs/en/adr/README.md` registry + `cmd/repoquality` |
| Git topic branch | `<type>/<kebab-slug>` | `fix/multi-country-frr-lock` | Pull request review |

## Identifier allocation and collision policy

- **ADR and RFC numbers:** allocated monotonically from the table in [../adr/README.md](../adr/README.md) and [../rfc/README.md](../rfc/README.md). Issued numbers are never reused when superseded or withdrawn.
- **Country-derived runtime objects:** derived deterministically from `--country=<CC>`. Operators running legacy non-standard names override `--route-map`, `--nft-set-v4`, `--nft-set-v6`, or `--marker-prefix` explicitly rather than mutating defaults.
- **Collision rule:** `--nft-set-v4` and `--nft-set-v6` must differ, and `--manifest-out`, `--target-output`, and `--manifest-key-file` must resolve to distinct paths; collisions fail closed before execution.

## Bad vs good examples

| Bad | Good | Reason |
|---|---|---|
| `--nftSetV4` / `GEOROUTE_nftSetV4` | `--nft-set-v4` / `GEOROUTE_NFT_SET_V4` | Violates `kebab-case` flag and `GEOROUTE_` env derivation |
| `docs/en/only-english.md` (no `docs/ru/` pair) | `docs/en/glossary.md` + `docs/ru/glossary.md` | Fails `bilingual-doc-parity` in `cmd/repoquality` |
| `scripts/release.sh` | `cmd/repoquality/main.go` or `cmd/cimetadata/main.go` | Fails `no-shell-script` in `cmd/repoquality` |
| Live public unicast IP or internal ASN in tests | `198.51.100.0/24` and ASN `65536` | Fails `no-private-leak` (must use RFC 5737 / RFC 3849 / RFC 5398) |
| `uses: actions/checkout@v7` | `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | Fails `workflow-action-sha-pin` in `cmd/repoquality` |
