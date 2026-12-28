---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "accepted"
date: "2026-12-28"
doc_type: "adr"
template: "../templates/adr.md"
---

# ADR-0006: Build the operator CLI grctl as a separate binary over one Protobuf contract

This record is for maintainers and contributors who build the operator command-line interface (CLI) `grctl`. It fixes the package boundaries, the transport and the dependencies of the CLI. After reading it, you can implement `grctl` without a change to the `georoute` daemon binary.

- **Status:** Accepted
- **Date:** 2026-12-28
- The CLI implementation in `main` is complete upon merge of #61.

The [grctl CLI reference](../specs/grctl-cli.md) defines every command, flag, exit code and security rule. This record gives the reasons.

## Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Accepted
    Proposed --> Rejected
    Accepted --> Superseded
    Accepted --> Deprecated
    Rejected --> [*]
    Superseded --> [*]
    Deprecated --> [*]
```

## Context

The following points describe the system at the time of the decision, before implementation. The implementation is now in `main`.

- Operators control `georoute` with process flags and read its state from logs, probes and metrics. The repository has no remote control interface.
- Issue #48 defines the control plane API contract. Issues #54, #49 and #55 implement the server. Issue #59 defines this contract. Issues #60 and #61 implement the CLI.
- The packages `cmd/grctl`, `internal/grctl` and `internal/controlplane/client` do not exist yet.
- `georoute` runs on exit nodes with access to FRR and `nftables`. Each additional dependency increases its attack surface.
- [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) defines four package tiers. It places `internal/cover`, `internal/manifest` and `internal/fsio` in Tier 0 and `internal/extras` in Tier 1.
- [architecture.go](../../../internal/repoquality/architecture.go) checks direct imports. It does not check transitive dependencies.
- [fsio.go](../../../internal/fsio/fsio.go), [private.go](../../../internal/fsio/private.go) and [extras.go](../../../internal/extras/extras.go) import `golang.org/x/sys/unix` without build tags. The packages `internal/fsio` and `internal/extras` do not support Windows.
- [go.mod](../../../go.mod) already contains `golang.org/x/crypto v0.62.0`, which supplies the `ssh/agent` package. `internal/manifest` takes HKDF from the Go standard library.

## Decision

### 1. Use one Go module and two binaries

1. `cmd/grctl` is a new command in the module `github.com/ioplane/georoute`.
2. `cmd/georoute` never imports `internal/grctl` or a CLI library.
3. Both binaries come from the same commit and carry the same version.
4. The offline flags of `georoute` stay in place. `grctl` does not replace them.

The Go linker includes only packages that a binary imports. A new command in the module therefore adds no code to `georoute`. The CLI reference defines the [size measurement](../specs/grctl-cli.md#binary-size-measurement) that proves this.

### 2. Keep the ADR-0003 package boundaries

```mermaid
flowchart TD
    subgraph T3["Tier 3: commands"]
        Grctl["cmd/grctl"]
        Daemon["cmd/georoute"]
    end
    subgraph T2["Tier 2: composition"]
        Cli["internal/grctl"]
        App["internal/app"]
    end
    subgraph T1["Tier 1: slices"]
        Client["internal/controlplane/client"]
        Extras["internal/extras"]
        Slices["frr, iosxe, gobgp, ocserv, providers, telemetry"]
    end
    subgraph T0["Tier 0: primitives"]
        Prim["fsio, manifest, cover"]
        Prov["provenance"]
    end
    Grctl --> Cli
    Cli --> Client
    Cli --> Extras
    Cli --> Prim
    Extras --> Prim
    Daemon --> App
    App --> Slices
    App --> Extras
    App --> Prim
    App --> Prov
    Cli -.->|"Forbidden"| App
    Cli -.->|"Forbidden"| Slices
    Cli -.->|"Forbidden"| Prov
```

| Package | Tier | Permitted internal imports |
|---|---|---|
| `cmd/grctl` | 3 | `internal/grctl` |
| `internal/grctl` | 2 | `internal/controlplane/client`, `internal/fsio`, `internal/manifest`, `internal/cover`, `internal/extras` |
| `internal/controlplane/client` | 1 | `api/gen/georoute/v1`, the generated Protobuf package from issue #54 |

`internal/extras` parses CIDR files. It is a Tier 1 source slice, but it uses no network. This record does not change its tier.

`grctl` must not depend on these packages, directly or transitively:

- `internal/app`
- `internal/frr`
- `internal/iosxe`
- `internal/gobgp`
- `internal/ocserv`
- `internal/providers`
- `internal/provenance`
- `internal/telemetry`

The issue that first adds the Go code of a package registers it in the import manifest. Issue #48 owns the Protobuf files and adds no Go code. Issue #54 generates `api/gen/georoute/v1` and registers it. [ADR-0007](0007-control-plane-api-contract.md) lists the server packages.

Two gates must enforce the boundary:

1. Issue #60 adds `cmd/grctl`, `internal/grctl` and `internal/controlplane/client` to the import manifest in [architecture.go](../../../internal/repoquality/architecture.go).
2. Issue #60 adds a Go check to `cmd/repoquality` that reads `go list -deps`. The check fails if `grctl` reaches a forbidden package.

The same check fails if `cmd/georoute` reaches a CLI library. The check is Go code because the repository forbids shell pipelines in CI. It must run for `linux/amd64` and `linux/arm64` with the same `CGO_ENABLED=0`, `GOOS` and `GOARCH` values as the build.

### 3. Use gRPC and HTTP/REST over one Protobuf schema

1. Protobuf v3 files are the single source of truth for messages, methods and errors.
2. The canonical remote transport is gRPC with `google.golang.org/grpc v1.86.0`.
3. The second transport is HTTP/REST with an OpenAPI 3.2.1 document. It serves unary operations. CI must check that the document matches the Protobuf schema.
4. Both transports use Transport Layer Security (TLS) 1.3 for remote access.
5. Local access uses gRPC over a Unix domain socket (UDS) with mode `0660` or `0600`. The server checks the peer credentials (peercred) of each connection.
6. One authorization function serves all transports. A transport never has its own access rules.

The project does not add ConnectRPC.

| Criterion | gRPC and HTTP/REST | ConnectRPC v2 |
|---|---|---|
| Wire contracts to test | gRPC and the documented REST interface | An additional Connect contract |
| Alignment with issue #48 | Same stack on the server and the client | A second server and client stack |
| Contract for clients without Protobuf | OpenAPI 3.2.1 document | The OpenAPI document is still necessary |
| Security gates | One interceptor and one HTTP middleware call one function | One more entry point for the same function |

ConnectRPC does not remove the REST contract that issue #48 requires. It would add a runtime, a code generator and conformance tests for the same operations.

### 4. Fix the dependency set

| Dependency | Version | Permitted use |
|---|---|---|
| `github.com/spf13/cobra` | `v1.10.2` | Command tree, help and shell completion |
| `github.com/pelletier/go-toml/v2` | `v2.4.3` | `~/.config/grctl/config.toml` |
| `go.yaml.in/yaml/v4` | `v4.0.0` | Only the encoder for `--output yaml` |
| `golang.org/x/term` | `v0.49.0` | Passphrase prompt without echo |
| `google.golang.org/grpc` | `v1.86.0` | Control plane client |
| `golang.org/x/crypto` | `v0.62.0`, already in `go.mod` | `ssh` and `ssh/agent` for operator signatures |
| `text/tabwriter`, `encoding/json` | Go standard library | Table and JSON output |

- Only `internal/grctl` imports the CLI libraries. Only `internal/controlplane/client` imports gRPC on the client side.
- `grctl` never parses YAML input.
- Issue #60 must confirm each version against the Go module proxy when it changes `go.mod`. A different version needs a change to this record before acceptance.

Two dependencies are forbidden in the core:

- **`gopkg.in/yaml.v3`:** its source repository is archived. New code must not depend on a module without maintenance.
- **`zalando/go-keyring`:** the core must not need CGO or a desktop session service. Exit nodes and CI jobs can run without such a service. `ssh-agent` already keeps operator keys outside `grctl`.

### 5. Build static binaries for eight platforms

`grctl` uses `CGO_ENABLED=0` on each platform:

| Operating system | `amd64` | `arm64` |
|---|---|---|
| Linux | Yes | Yes |
| macOS | Yes | Yes |
| Windows | Yes | Yes |
| FreeBSD | Yes | Yes |

Windows is a target, not a current capability. These files in the `grctl` dependency graph contain Unix code without build tags:

| File | Unix code |
|---|---|
| [internal/fsio/fsio.go](../../../internal/fsio/fsio.go) | `unix.Flock`, `unix.O_NOFOLLOW`, `syscall.Stat_t` |
| [internal/fsio/private.go](../../../internal/fsio/private.go) | `unix.O_NOFOLLOW`, `syscall.Stat_t` |
| [internal/extras/extras.go](../../../internal/extras/extras.go) | `unix.O_NOFOLLOW` |

Issue #60 must split the platform code with build tags in the complete `grctl` dependency graph. This scope includes `internal/fsio` and `internal/extras`. The Windows files must reject a symlink and check the file owner and the access control list. If they cannot make a check, `grctl` must reject the file.

The acceptance criteria of issue #60 must include both Windows builds. Run them in the development container:

```bash
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o build/windows-amd64/grctl.exe ./cmd/grctl
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -o build/windows-arm64/grctl.exe ./cmd/grctl
```

Expected result: each command exits with code `0`. The builds are the final check, because a new import can add Unix code outside the table.

### 6. Put the security decisions in the shared contract

- The client accepts only TLS 1.3 and has no flag that disables certificate verification.
- Operators sign requests with Ed25519 keys. Automation signs requests with keys from HKDF-SHA-256 and HMAC-SHA-256.
- Role-based access control (RBAC) and separation of duties (SoD) give the same result on each transport.

The [security model](../specs/grctl-cli.md#security-model) defines the details.

## Consequences

- **Easier:** operators inspect and control many exit nodes without a shell on each node.
- **Easier:** the `georoute` binary stays free of the command parser, the TOML decoder and the YAML encoder.
- **Easier:** one Protobuf schema gives equal behavior on gRPC and HTTP/REST.
- **Harder:** `grctl` cannot check the content of a GoBGP Schema v2 feed. That code is in `internal/gobgp`. Operators use `georoute` for the complete check.
- **Harder:** Windows support needs a port of the file safety code in `internal/fsio` and `internal/extras`, and a separate test runner.
- **Harder:** each unary control plane operation needs a gRPC test and a REST test with the same authorization result.
- **Maintenance:** maintainers update the import manifest and the transitive dependency check with each new package edge.
- **Maintenance:** maintainers track security notices for the new modules.
- **Maintenance:** [.goreleaser.yml](../../../.goreleaser.yml) needs new build entries for `grctl`. It has no Windows build today.

The first diagram shows the current trust zones of `georoute`, Zone 0 to Zone 3.

![Trust boundaries of georoute](../../assets/threat-model-boundaries.svg)

The second diagram, from issue #48, shows the control plane zones, Zone C0 to Zone C4. `grctl` is in Zone C0. The diagram is in `main`.

![Trust boundaries of the georoute control plane API](../../assets/control-plane-trust-boundaries.svg)

## Alternatives

| Alternative | Reason not chosen |
|---|---|
| Add subcommands to `georoute` | The daemon binary would contain the CLI libraries on each exit node |
| Create a nested Go module in this repository | Go restricts `internal` imports by import path prefix, so a nested module under the same prefix could import them. A second `go.mod` adds separate version management, a `replace` directive and release coordination. It does not reduce the size of the `georoute` binary |
| Create a separate repository with another module path | Go would reject the imports of the `internal` packages, so `grctl` would need copies of the manifest and cover code |
| Import `internal/app` for complete feature parity | `grctl` would contain the FRR, IOS XE and provider code |
| Use ConnectRPC v2 | It adds a second wire stack next to the one from issue #48 |
| Use only HTTP/REST | The `watch` command needs a typed server stream, which gRPC provides |
| Use only gRPC | Clients without Protobuf tools would have no documented interface |
| Use the `flag` package without a command library | The project would maintain its own command tree, help and completion for three shells |
| Store secrets with `zalando/go-keyring` | The core must not need CGO or a desktop session service |

## Evidence

- [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) defines the package tiers.
- [architecture.go](../../../internal/repoquality/architecture.go) contains the import manifest and the direct import check.
- [artifacts.go](../../../internal/app/artifacts.go) shows that the Schema v2 and ocserv content checks use `internal/gobgp` and `internal/ocserv`.
- [manifest.go](../../../internal/manifest/manifest.go) implements the signature domains, HKDF and HMAC.
- [fsio.go](../../../internal/fsio/fsio.go) implements the bounded readers and shows the Unix dependency.
- [private.go](../../../internal/fsio/private.go) and [extras.go](../../../internal/extras/extras.go) show the other Unix dependencies of `grctl`.
- [go.mod](../../../go.mod) lists the current dependencies and contains no CLI library.
- [grctl CLI reference](../specs/grctl-cli.md) contains the complete interface contract.

These commands show the current daemon dependencies. Run them in the development container:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go list -deps ./cmd/georoute
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go list -deps ./cmd/georoute
```

Expected result: the output contains no `cobra`, `go-toml`, `yaml` or `golang.org/x/term` package.
