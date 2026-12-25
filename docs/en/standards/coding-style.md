---
owner: "@dantte-lp"
last_reviewed: "2026-12-26"
status: "active"
---

# Go coding style and verification standard

This contract covers runtime pinning, forbidden constructs, failure propagation, determinism, and test discipline in `georoute`. Formatting details (`gofmt`, `gofumpt`, `goimports`) live in [../../../.golangci.yml](../../../.golangci.yml) rather than prose.

## Toolchain and dependency pins

- **Language and compiler:** Go `1.27.5` pinned via both `go 1.27.5` and `toolchain go1.27.5` in [../../../go.mod](../../../go.mod) and digest-pinned `docker.io/library/golang:1.27.5-trixie` in [../../../Containerfile](../../../Containerfile) and [../../../Containerfile.dev](../../../Containerfile.dev).
- **Linter and formatter:** official `golangci-lint` `v2.16.0` binary copied from its digest-pinned image (never compiled via `go install`), running `linters.default: all` with `severity.default: error`.
- **Vulnerability gate:** `golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...`.

## Forbidden constructs and their analyzers

| Forbidden construct | Reason | Enforcing check |
|---|---|---|
| `unsafe`, `math/rand`, `io/ioutil`, stdlib `log` | Memory unsafety, weak RNG, deprecated APIs, unstructured logs | `depguard` in `.golangci.yml` |
| `fmt.Print*` / `println` | Bypasses structured `log/slog` or explicit `io.Writer` streams | `forbidigo` in `.golangci.yml` |
| `#nosec` comments | Hides security findings without `nolintlint` review | `gosec` (`nosec: false`) + `nolintlint` |
| Mutable package globals | Causes hidden data races across parallel tests and daemon ticks | `gochecknoglobals` in `.golangci.yml` |
| Unbounded `io.ReadAll` or `gzip.NewReader` | Allows OOM or decompression bombs from remote feeds | Review + unit bounds tests |
| Swallowed errors or clamped/zeroed malformed inputs | Turns data corruption into silent routing hijacks | `errcheck`, `gosec` (`G104`), negative unit tests |
| `.sh` scripts or multi-command CI `run:` steps | Word-splitting hazards and unverified shell logic | `cmd/repoquality` (`no-shell-script`, `workflow-single-command-run`) |

## Error, concurrency, and determinism policy

- **Fail-closed errors:** wrap external and OS errors with `%w`, expose static sentinel errors (`err113`) for `errors.Is`/`errors.As`, and publish files only via `CreateTemp` + `Sync` + `Rename`.
- **Goroutine lifecycle:** every spawned goroutine must have an owner, cancellation path, and join before return. Every Go package runs `goleak.VerifyTestMain(m)` in `TestMain`.
- **Determinism:** sort aggregated prefix covers and diff outputs canonically; support `SOURCE_DATE_EPOCH` in feed rendering and SBOM generation (`ci/metadata.go`).
- **Tests:** run `go test -race -shuffle=on -covermode=atomic ./...` with `httptest` local servers and temporary directories (`t.TempDir()`); tests must never contact external networks.
