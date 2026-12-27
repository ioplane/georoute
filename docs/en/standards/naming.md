---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Naming standard

This reference is for contributors and operators who name artifacts in `github.com/ioplane/georoute`. It defines the name pattern and the check for files, packages, CLI flags, routing objects, branches and decision records. Use it to choose a valid name before you create an artifact.

## Identifier derivation

GeoRoute derives runtime object names from `--country=<CC>`. It derives each environment variable name from the flag name, not from the country. The diagram uses `--country=UZ`.

```mermaid
flowchart LR
    Country["--country=UZ"] --> Upper["Uppercase code: UZ"]
    Country --> Lower["Lowercase code: uz"]
    Upper --> RouteMap["FRR route-map: MARK-UZ-EXIT"]
    Upper --> Marker["FRR markers: BEGIN-UZ-FEED-V4, END-UZ-FEED-V4"]
    Upper --> IOSXE["IOS XE: PL-GEOROUTE-UZ-V4, RM-GEOROUTE-UZ-OUT"]
    Lower --> Sets["nftables sets: uz_v4, uz_v6"]
    Flag["Flag name: --frr-reload-mode"] --> Env["Environment: GEOROUTE_FRR_RELOAD_MODE"]
```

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
| Documentation template | `docs/{en,ru}/templates/<doc-type>.md` | `docs/en/templates/reference.md` | `go run ./cmd/repoquality` (parity) + review |
| ADR file | `docs/{en,ru}/adr/NNNN-<kebab-slug>.md` | `docs/en/adr/0002-separate-bgp-origin-from-nftables-pbr.md` | `docs/en/adr/README.md` registry + `cmd/repoquality` |
| Git topic branch | `<type>/<kebab-slug>` | `fix/multi-country-frr-lock` | Pull request review |

## Identifier allocation and collision policy

- **Architecture Decision Record (ADR) and Request for Comments (RFC) numbers:** allocate them monotonically from the tables in [../adr/README.md](../adr/README.md) and [../rfc/README.md](../rfc/README.md). Never reuse an issued number after a document is superseded or withdrawn.
- **Country-derived runtime objects:** GeoRoute derives them deterministically from `--country=<CC>`. For legacy non-standard names, set `--route-map`, `--nft-set-v4`, `--nft-set-v6` or `--marker-prefix` explicitly. Do not change the defaults.
- **Collision rule for sets:** `--nft-set-v4` and `--nft-set-v6` must differ.
- **Collision rule for paths:** `--manifest-out`, `--target-output` and `--manifest-key-file` must resolve to distinct canonical paths.
- **Failure behavior:** a collision stops the process before any network operation.

## Bad and good names

| Bad | Good | Reason |
|---|---|---|
| `--nftSetV4` / `GEOROUTE_nftSetV4` | `--nft-set-v4` / `GEOROUTE_NFT_SET_V4` | Violates `kebab-case` flag and `GEOROUTE_` env derivation |
| `docs/en/only-english.md` (no `docs/ru/` pair) | `docs/en/glossary.md` + `docs/ru/glossary.md` | Fails `bilingual-doc-parity` in `cmd/repoquality` |
| `scripts/release.sh` | `cmd/repoquality/main.go` or `cmd/cimetadata/main.go` | Fails `no-shell-script` in `cmd/repoquality` |
| Live public unicast IP or internal ASN in tests | `198.51.100.0/24` and ASN `65536` | Fails `no-private-leak` (must use RFC 5737 / RFC 3849 / RFC 5398) |
| `uses: actions/checkout@v7` | `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` | Fails `workflow-action-sha-pin` in `cmd/repoquality` |

## Examples

Show the names that GeoRoute derives for Uzbekistan without a change to the host:

```bash
sudo georoute --country=UZ --dry-run
```

The summary contains the derived set names. The example omits the `time` and `run_id` fields:

```text
level=INFO msg="dry-run summary" country=uz nft_set_v4=uz_v4 v4_count=<N> nft_set_v6=uz_v6 v6_count=<N>
```

Keep legacy names on an existing host:

```bash
sudo georoute \
  --country=UZ \
  --route-map=LEGACY-UZ-EXIT \
  --nft-set-v4=legacy_uz_v4 \
  --nft-set-v6=legacy_uz_v6 \
  --marker-prefix=LEGACY-UZ-FEED \
  --dry-run
```

Check the repository names inside the development container:

```bash
go run ./cmd/repoquality
```

Expected result: exit code `0`.

## Related documents

- [Go coding style and verification standard](coding-style.md)
- [Documentation standard](documentation.md)
- [Documentation templates](../templates/README.md)
- [Configuration and CLI reference](../configuration.md)
