# Contributing to GeoRoute

GeoRoute controls BGP route origination and kernel policy-routing tables on production edge nodes. Every change must preserve fail-closed behavior, deterministic output, and atomic rollback guarantees.

## Engineering rules

1. **Order-correct and rollback-safe updates.** Local FRR updates (`--target=frr`) pre-validate candidate syntax via `vtysh -C` before touching nftables, update `inet pbr` sets atomically via `nft -f -` before advertising BGP prefixes, and hold `.georoute-frr.lock` across the entire `frr.conf` transaction. See [docs/en/architecture/overview.md](docs/en/architecture/overview.md).
2. **Fail-closed input handling.** Bound all external reads, reject symlinks (`O_NOFOLLOW`), forbid `/0` default routes and IPv4-mapped IPv6 prefixes, and return typed errors that halt publication on failure.
3. **Zero lint, policy, or vulnerability findings.** Code must pass `golangci-lint` v2.16.0 (`default: all`, `severity.default: error`), `govulncheck`, `go test -race` with `goleak`, and `go run ./cmd/repoquality`.
4. **Container-only verification.** Run builds, formatters, linters, and tests inside the pinned `Containerfile.dev` image (`make podman-ci`). Do not add `.sh` shell scripts or multi-command CI `run:` steps.
5. **Bilingual documentation parity.** Update both `docs/en/` and `docs/ru/` in the same pull request whenever flags, metrics, or operational procedures change.

## Containerized workflow

```bash
make podman-build
make podman-test
make podman-ci
```

`make podman-ci` runs the exact non-mutating check chain enforced by GitHub Actions.

## Commit messages and releases

Follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) so Release Please computes SemVer bumps and updates [CHANGELOG.md](CHANGELOG.md) automatically:

```text
feat(ipintel): verify set-difference boundary points after blocklist subtraction
fix(frr): hold shared frr.conf lock across multi-country reload transactions
docs(runbook): document incremental vtysh rollback verification
```

Allowed types: `feat`, `fix`, `perf`, `sec`, `refactor`, `docs`, `test`, `build`, `ci`, `chore`.

## Pull request checklist

1. Create a topic branch from `main` (see [docs/en/standards/naming.md](docs/en/standards/naming.md)).
2. Include unit tests (and negative failure-branch tests for every new guard).
3. Ensure `make podman-ci` exits 0 with zero diagnostics.
4. Use only RFC 5737 / RFC 3849 / RFC 5398 addresses and ASNs in examples and fixtures.

## Code of conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
