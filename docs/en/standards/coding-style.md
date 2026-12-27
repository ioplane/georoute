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
- **Determinism:** sort aggregated prefix covers and diff outputs canonically; support `SOURCE_DATE_EPOCH` in feed rendering and SBOM generation (`cmd/cimetadata`).
- **Tests:** run `go test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out ./...` with local `httptest` servers and `t.TempDir()`. Tests must never contact external networks.
- **Coverage:** run `go run ./cmd/repoquality -coverage-profile=coverage.out`. Each package with production Go files needs a [coverage floor](../../../internal/repoquality/coverage.go). Missing results and coverage below the floor block CI. The comparison uses unrounded statement counts.

## GitHub Actions runners and Blacksmith cache policy

- **Runner label and restricted block YAML:** every GitHub Actions job runs on `blacksmith-4vcpu-ubuntu-2404` or `blacksmith-4vcpu-ubuntu-2404-arm` (`workflow-blacksmith-runner`), validated alongside `actionlint` (`v1.7.12`) and `cmd/repoquality` rule `workflow-block-yaml` (LF-only UTF-8 block YAML without flow collections, tags, anchors, merge keys, or multiline plain scalars; `run:` steps forbid `${{ ... }}` interpolation and pass dynamic values via `env:`).
- **Verification caching:** CI, CodeQL, and pre-release verification jobs disable redundant `actions/setup-go` tar archiving (`cache: false`), use Blacksmith's native Go 1.27.5 `GOCACHEPROG` for compilation artifacts with `BLACKSMITH_GOCACHEPROG_DISABLE_TEST_SHARING=1` on `-race -shuffle=on`, cache `~/go/pkg/mod` via colocated `actions/cache@v6.1.0` across all three verification workflows, and additionally cache `~/.cache/go-build/fuzz` in `CI` (`ci.yml`).
- **Release isolation and BuildKit sticky disks:** artifact-publishing jobs disable remote build caching (`GOCACHEPROG=""` and `GOENV="off"` at both job and step `env` levels so `$GITHUB_ENV` cannot re-enable it, `cache: false` in `actions/setup-go`, and isolated `${{ runner.temp }}` `GOCACHE`/`GOMODCACHE` paths at step level), use `useblacksmith/setup-docker-builder@v2.4.0` (`cache-key: deploy/docker/Containerfile.release`), and execute `go run ./cmd/cimetadata clean-buildkitd` before `goreleaser release --clean`. Enable **Branch Protection** for Sticky Disks and Build Cache in `Blacksmith Settings -> Caching` so `pull_request` runs have read-only cache access and cannot mutate snapshots used by `main` and release tags.
