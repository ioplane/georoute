---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Go coding style and verification standard

This reference is for contributors who change Go code or CI workflows in `georoute`. It defines the tool pins, forbidden constructs, failure rules, test rules and runner policy. Use it to write a change that passes the blocking verification gate.

Formatting details (`gofmt`, `gofumpt`, `goimports`) live in [../../../.golangci.yml](../../../.golangci.yml).

## Verification gate

`make podman-ci` runs the `make ci` checks in the development container. GitHub Actions runs its verification jobs on Blacksmith x86_64 and arm64 runners. Release jobs do not use the shared build cache.

```mermaid
flowchart TD
    Change["Code change"] --> Local["make podman-ci"]
    subgraph Container["Development container, Go 1.27.5"]
        Format["golangci-lint fmt --diff"] --> Vet["go vet"]
        Vet --> Lint["golangci-lint v2.16.0"]
        Lint --> Policy["cmd/repoquality"]
        Policy --> Vuln["govulncheck v1.11.0"]
        Vuln --> Race["go test -race -shuffle=on"]
        Race --> Coverage["Coverage floors"]
    end
    Local --> Format
    Coverage --> X64["CI on Blacksmith x86_64"]
    Coverage --> ARM["CI on Blacksmith arm64"]
    X64 --> Release["Isolated release job without shared build cache"]
    ARM --> Release
```

## Toolchain and dependency pins

| Tool | Pin | Rule |
|---|---|---|
| Go language and compiler | `1.27.5` | [../../../go.mod](../../../go.mod) sets both `go 1.27.5` and `toolchain go1.27.5` |
| Go container image | `docker.io/library/golang:1.27.5-trixie` | [../../../Containerfile](../../../Containerfile) and [../../../Containerfile.dev](../../../Containerfile.dev) pin the image by sha256 digest |
| `golangci-lint` | `v2.16.0` | Copy the official binary from its digest-pinned image. Never compile it via `go install`. Run `linters.default: all` with `severity.default: error`. |
| `govulncheck` | `v1.11.0` | Run `golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...` |
| `actionlint` | `v1.7.12` | Check every GitHub Actions workflow |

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

## Error, concurrency and determinism policy

### Fail-closed errors

- Wrap external and OS errors with `%w`.
- Expose static sentinel errors (`err113`) for `errors.Is` and `errors.As`.
- Publish files only via `CreateTemp` + `Sync` + `Rename`.

This function follows the first two rules:

```go
var ErrEmptyFeed = errors.New("empty feed")

func loadFeed(path string) ([]byte, error) {
	raw, err := fsio.ReadRegularBounded(path, maxFeedBytes, false)
	if err != nil {
		return nil, fmt.Errorf("read feed: %w", err)
	}
	if len(raw) == 0 {
		return nil, ErrEmptyFeed
	}

	return raw, nil
}
```

### Goroutine lifecycle

- Give every goroutine an owner, a cancellation path and a join before return.
- Run `goleak.VerifyTestMain(m)` in `TestMain` of every Go package.

### Determinism

- Sort aggregated prefix covers and diff outputs canonically.
- Support `SOURCE_DATE_EPOCH` in feed rendering and SBOM generation (`cmd/cimetadata`).

### Tests and coverage

- Use local `httptest` servers and `t.TempDir()`. Tests must never contact external networks.
- Set a [coverage floor](../../../internal/repoquality/coverage.go) for each package with production Go files.
- Missing results and coverage below the floor block CI. The comparison uses unrounded statement counts.

## GitHub Actions runners and workflow syntax

| Rule | Requirement | Enforcing check |
|---|---|---|
| Runner label | Every job runs on `blacksmith-4vcpu-ubuntu-2404` or `blacksmith-4vcpu-ubuntu-2404-arm` | `workflow-blacksmith-runner` |
| Block YAML | LF-only UTF-8 block YAML without flow collections, tags, anchors, merge keys or multiline plain scalars | `workflow-block-yaml` in `cmd/repoquality` + `actionlint` (`v1.7.12`) |
| Dynamic values | `run:` steps forbid `${{ ... }}` interpolation. Pass dynamic values via `env:`. | `cmd/repoquality` |

## Blacksmith cache policy

### Verification jobs

CI, CodeQL and pre-release verification (`verify`) jobs follow these rules:

- Set `cache: false` in `actions/setup-go` to disable redundant tar archives.
- Use the native Blacksmith Go 1.27.5 `GOCACHEPROG` for compilation artifacts.
- Set `BLACKSMITH_GOCACHEPROG_DISABLE_TEST_SHARING=1` on `-race -shuffle=on` steps.
- Cache `~/go/pkg/mod` via colocated `actions/cache@v6.1.0` in all three verification workflows.
- Cache `~/.cache/go-build/fuzz` only in `CI` (`ci.yml`).

### Release isolation

Jobs that publish artifacts disable remote build caching:

| Setting | Value | Level |
|---|---|---|
| `GOCACHEPROG` | `""` | Both job `env` and step `env`, so `$GITHUB_ENV` cannot re-enable it |
| `GOENV` | `"off"` | Both job `env` and step `env`, so `$GITHUB_ENV` cannot re-enable it |
| `cache` in `actions/setup-go` | `false` | Step |
| `GOCACHE`, `GOMODCACHE` | Isolated `${{ runner.temp }}` paths | Step |

### BuildKit sticky disks

1. Use `useblacksmith/setup-docker-builder@v2.4.0` with `cache-key: deploy/docker/Containerfile.release`.
2. Run `go run ./cmd/cimetadata clean-buildkitd` before `goreleaser release --clean`.
3. Enable **Branch Protection** for Sticky Disks and Build Cache in `Blacksmith Settings -> Caching`.

With Branch Protection, `pull_request` runs have read-only cache access. They cannot change snapshots that `main` and release tags use.

## Examples

Run the complete gate from the repository root:

```bash
make podman-ci
```

Expected result: exit code `0`.

Run the race tests and the coverage check inside the development container:

```bash
go test -race -shuffle=on -covermode=atomic -coverprofile=coverage.out ./...
go run ./cmd/repoquality -coverage-profile=coverage.out
```

Run one check inside the development container:

```bash
golangci-lint run ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

## Related documents

- [Naming standard](naming.md)
- [Documentation standard](documentation.md)
- [Security threat model](../security/threat-model.md)
- [Release process](../releasing.md)
