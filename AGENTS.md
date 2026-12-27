# Repository engineering contract

This document defines the authoritative engineering rules and verification gates for `github.com/ioplane/georoute`.

## Contracts and machine checks

| Axis | Canonical document | Machine check |
|---|---|---|
| Naming | [docs/en/standards/naming.md](docs/en/standards/naming.md) | `go run ./cmd/repoquality` |
| Go coding style & failure handling | [docs/en/standards/coding-style.md](docs/en/standards/coding-style.md) | `golangci-lint run ./...` |
| Architecture decisions | [docs/en/adr/](docs/en/adr/) | `go run ./cmd/repoquality` |
| Threat model & input bounds | [docs/en/security/threat-model.md](docs/en/security/threat-model.md) | `go test -race ./...` + `govulncheck ./...` |
| Bilingual documentation parity | [docs/en/index.md](docs/en/index.md) / [docs/ru/index.md](docs/ru/index.md) | `go run ./cmd/repoquality` |
| Documentation standard & templates | [docs/en/standards/documentation.md](docs/en/standards/documentation.md) / [docs/en/templates/README.md](docs/en/templates/README.md) | `go run ./cmd/repoquality` (parity, fence tags, links, sanitization) + review (front matter, prose, diagrams) |

## Mandatory rules

1. **Container-only verification.** Run all builds, linters, vulnerability scans, and tests inside the pinned `Containerfile.dev` or digest-pinned `golang:1.27.5-trixie` and `golangci-lint:v2.16.0` containers (`make podman-ci`). Never rely on an unpinned host toolchain.
2. **Fail-closed error paths.** Every external input (RIPE Stat JSON, gzip cache, IP intelligence pages, `bgp.tools` JSONL/CSV, operator extras, PEM CA bundles, SSH keys, RFC 8785 manifests) must be bounded in size and validated into typed values before mutating state. Reject `/0` default routes, empty feeds, IPv4-mapped IPv6 addresses, and symlinks (`O_NOFOLLOW`).
3. **Control-plane / data-plane ordering.** When updating local FRR and nftables (`--target=frr`), pre-validate FRR syntax (`vtysh -C`) before mutating `nft`, apply `nft -f -` before advertising prefixes via BGP, and hold the shared `.georoute-frr.lock` across the entire `frr.conf` read-splice-apply transaction.
4. **No shell scripts.** Shell scripts (`.sh`, `.bash`) and multi-command GitHub Actions `run:` blocks (`&&`, `||`, `;`, `|`, multi-line `run: |`) are forbidden. Implement repository automation in Go (`cmd/repoquality`, `cmd/cimetadata`).
5. **Public sanitization and clean authorship.** Use only RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 (`2001:db8::/32`), and RFC 5398 (`64496..64511`, `65536..65551`) addresses and ASNs in tests and documentation. Never commit private hostnames, credentials, local tracker directories, or automated generator attribution trailers.
6. **Standardized bilingual documentation.** Every Markdown file under `docs/en/` must have an accurate Russian counterpart at the identical relative path under `docs/ru/`. Create new documents from the [templates](docs/en/templates/README.md) and follow the [documentation standard](docs/en/standards/documentation.md). Every active document must contain language-tagged code examples and at least one Mermaid diagram. Complex topologies, pipelines, supply chains, and trust boundaries must also use self-contained SVG diagrams under `docs/assets/`. Accepted ADRs `0001..0003` are frozen.

## Verification gate

Run the complete blocking gate suite before every pull request or release:

```bash
make podman-ci
```

The suite executes `golangci-lint fmt --diff`, `go vet ./...`, `golangci-lint config verify`, `golangci-lint run ./...`, `go run ./cmd/repoquality`, `govulncheck ./...`, and `go test -race -shuffle=on -covermode=atomic ./...` (with `goleak` goroutine leak verification).
