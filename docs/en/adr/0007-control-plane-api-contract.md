---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "accepted"
date: "2026-12-28"
doc_type: "adr"
template: "../templates/adr.md"
---

# ADR-0007: Expose the control plane through one Protobuf contract, two transports and one policy path

This record is for maintainers and contributors who build the `georoute` control plane server. It fixes the package boundaries, the wire contracts and the security decisions of the control plane API. After reading it, you can implement the server without a change to the routing slices.

- **Status:** Accepted
- **Date:** 2026-12-28
- The control plane server is implemented in `main`.

The [control plane API reference](../specs/control-plane-api.md) defines each operation, status and limit. This record gives the decisions and their reasons.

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

- `georoute` has no remote control interface. Operators use process flags, logs, probes and metrics.
- [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) defines four package tiers. Tier 1 slices do not import each other's targets or sources. `internal/app` composes them in Tier 2.
- [ADR-0006](0006-grctl-operator-cli-architecture.md) selects gRPC and HTTP/REST over one Protobuf schema for the command-line interface (CLI) `grctl`.
- The [grctl CLI reference](../specs/grctl-cli.md#security-model) fixes the client side of authentication, replay protection and idempotency. It leaves the body limit, the state store and the first `key-admin` keys to issue #48.
- [app.go](../../../internal/app/app.go) holds the per-country lock for the complete life of the process. A second process cannot change the same country.
- [architecture.go](../../../internal/repoquality/architecture.go) rejects each package that is not in its import manifest.
- Issue #48 delivers this contract: the OpenAPI 3.2.1 document, the Protobuf v3 files, this record, the trust diagram and the API reference. It adds no Go code.
- Issues #54, #49 and #55 implement the server. Issue #60 implements the client. The Go packages in this record do not exist yet.

## Decision

### 1. Put the server in a Tier 1 slice behind a narrow interface

`internal/controlplane` defines the interface `Operations`. `internal/app` implements it and passes it to the server. The dependency therefore points from Tier 2 to Tier 1.

```mermaid
flowchart TD
    subgraph T3["Tier 3: commands"]
        Daemon["cmd/georoute"]
        Grctl["cmd/grctl"]
    end
    subgraph T2["Tier 2: composition"]
        App["internal/app implements Operations"]
        Cli["internal/grctl"]
    end
    subgraph T1["Tier 1: slices"]
        CP["internal/controlplane defines Operations"]
        Auth["internal/controlplane/auth"]
        Client["internal/controlplane/client"]
        Slices["frr, gobgp, iosxe, ocserv, providers, ripe"]
    end
    subgraph T0["Tier 0: primitives and generated code"]
        Gen["api/gen/georoute/v1"]
        Fsio["fsio"]
        Man["manifest"]
        Prov["provenance"]
    end
    Daemon --> App
    Grctl --> Cli
    App --> CP
    App --> Slices
    App --> Prov
    Cli --> Client
    CP --> Auth
    CP --> Gen
    CP --> Fsio
    Auth --> Fsio
    Auth --> Man
    Client --> Gen
    CP -.->|"Forbidden"| App
    CP -.->|"Forbidden"| Slices
    CP -.->|"Forbidden"| Prov
```

| Package | Tier | Permitted internal imports |
|---|---|---|
| `api/gen/georoute/v1` | 0 | None |
| `internal/controlplane/auth` | 1 | `internal/fsio`, `internal/manifest` |
| `internal/controlplane` | 1 | `api/gen/georoute/v1`, `internal/controlplane/auth`, `internal/fsio` |
| `internal/controlplane/client` | 1 | `api/gen/georoute/v1` |
| `internal/app` | 2 | Its current imports and `internal/controlplane` |

`internal/controlplane` must not import these packages, directly or transitively:

- `internal/app`
- `internal/frr`
- `internal/gobgp`
- `internal/iosxe`
- `internal/ocserv`
- `internal/providers`
- `internal/provenance`
- `internal/ripe`

The issue that first adds the Go code of a package must also register this package in `allowedInternalImports()`:

| Issue | Packages that it registers | Other work in the same issue |
|---|---|---|
| #54 | `api/gen/georoute/v1`, `internal/controlplane/auth` | Cross-oracle known answer tests (KATs) for authentication |
| #49, #55 | `internal/controlplane` | HTTP/REST and gRPC servers, size difference of `georoute` |
| #60 | `cmd/grctl`, `internal/grctl`, `internal/controlplane/client` | Build tags for Windows, size check of both binaries |

The first of issues #49 and #55 to merge registers `internal/controlplane`. It also adds the import of this package to the entry of `internal/app`.

The interface has this shape. The implementation can add typed fields, but not a method that accepts a path, a command or a raw flag:

```go
// Operations is the only way from the control plane to routing state.
type Operations interface {
	Health(ctx context.Context) (Health, error)
	Status(ctx context.Context, country string) ([]CountryStatus, error)
	StartRun(ctx context.Context, req RunRequest) (Run, error)
	Run(ctx context.Context, runID string) (Run, error)
	Prefixes(ctx context.Context, query PrefixQuery) (PrefixPage, error)
	BreakerBaselines(ctx context.Context, filter BreakerFilter) ([]BreakerBaseline, error)
	BreakerBaseline(ctx context.Context, key BreakerKey) (BreakerBaseline, error)
	GrantOverride(ctx context.Context, grant OverrideGrant) error
	Targets(ctx context.Context) ([]Target, error)
	Target(ctx context.Context, kind TargetKind) (Target, error)
	Watch(ctx context.Context, filter EventFilter, emit func(Event) error) error
}
```

### 2. Send each routing change through `internal/app`

1. The server never writes a target, a baseline or a routing file. Each such change goes through `Operations`.
2. A run from the API uses the same function as a scheduled run. It keeps the per-country `flock`, `.georoute-frr.lock`, the circuit breaker, `commitPair` and the IOS XE revert timer.
3. One country has at most one active run, scheduled or from the API. During this run, a new API request fails with `RUN_IN_PROGRESS`.
4. A request selects only a served country, a configured target and `dry_run`. The process configuration supplies all other settings.
5. The API has no equivalent of `--force`, `--circuit-breaker-override` or `--iosxe-unsafe-no-revert-timer`.
6. An approved override applies to one key and one candidate digest. `internal/app` consumes it before the target commit, so a crash cannot apply it twice.

`internal/controlplane` owns its security state: the key registry, the nonces, the idempotency records, the requests and the audit log. This state changes no route.

### 3. Use one Protobuf schema and two transports

| Transport | Contract | Operations | Protection |
|---|---|---|---|
| gRPC over TLS | [control_plane.proto](../../../api/proto/georoute/v1/control_plane.proto) | All | Transport Layer Security (TLS) 1.3 only |
| HTTP/REST over TLS | [georoute.yaml](../../../api/openapi/georoute.yaml), OpenAPI 3.2.1 | All unary operations | TLS 1.3 only |
| gRPC over a Unix domain socket (UDS) | The same Protobuf files | All | Mode `0660` or `0600` and peer credentials |

1. The Protobuf files are the source of truth. Each OpenAPI `operationId` equals a Protobuf method name.
2. The first change that adds server code must add a Go check to `cmd/repoquality`. The check compares operations, fields and enum values of both files.
3. The Protobuf files import only `google/protobuf/timestamp.proto`. `buf lint` therefore needs no network.
4. The control plane uses its own listener. It is off by default and does not share the address of the health probes.
5. `api/gen/georoute/v1` is outside `internal/`, so another Go module can import it. The project guarantees only the wire compatibility that `buf breaking` checks. It does not guarantee a Go API.
6. Collections that grow use cursor pages. The collections from the daemon configuration have at most 1000 items, and the daemon does not start above this limit. The API never truncates a list silently.
7. The page field is `next_cursor` in `snake_case`, and an empty string marks the last page. This is an intentional difference from the common form `nextCursor: null`. A proto3 string has no `null`, so the JSON and Protobuf schemas stay equal without a nullable wrapper.
8. Each operation with status `202` has an operation that reads the state of its result. The `Location` header names it.

### 4. Authenticate each request with a signature

1. An operator signs with `ed25519`. Automation signs with `hkdf-hmac-sha256`. Both sign the same RFC 8785 canonical request.
2. mTLS is optional. A client certificate and peer credentials never replace the signature.
3. After the signature check, the server registers `(key_id, nonce)` in one atomic operation and before the handler.
4. The signed `operation` uses the request target exactly as received. A proxy that ends TLS or rewrites the target is not supported.
5. Health and identity operations also need a signature. The API has no anonymous operation.

### 5. Use one policy path for all transports

```mermaid
flowchart TD
    Grpc["gRPC interceptor"] --> Verify
    Rest["HTTP middleware"] --> Verify
    Uds["UDS interceptor and peer credentials"] --> Verify
    Verify["Verify limits, headers, digest and signature"] --> Nonce["Register the nonce"]
    Nonce --> Policy{"Do RBAC and SoD permit the request?"}
    Policy -->|"No"| Deny["Audit and deny"]
    Policy -->|"Yes, read"| Ops["Operations"]
    Policy -->|"Yes, mutation"| Idem{"State of the Idempotency-Key?"}
    Idem -->|"New"| Audit["Audit, then execute"]
    Audit --> Ops
    Idem -->|"Complete, same request"| Stored["Return the stored response"]
    Idem -->|"In progress or different request"| Conflict["Reject with 409"]
```

1. One function applies role-based access control (RBAC) and separation of duties (SoD) for each transport. This rule meets `CRYPTO-024`.
2. The roles are `viewer`, `operator`, `approver`, `auditor` and `key-admin`. An operation without a rule is denied.
3. The approver of an override or a key must be a different principal than the requester. The server compares principals, not keys.
4. A key revocation needs one principal. A second approval would extend the life of a stolen key.
5. An idempotency record binds the body digest, the signed `operation` and `wire_protocol`. The value is `http-json` or `grpc-protobuf`.
6. Errors use RFC 9457 in HTTP/REST and a status with `georoute.v1.ErrorDetail` in gRPC. Both contain the same `reason` and the same list of invalid fields, `errors`.
7. The audit log also records local host commands. Such a record has `wire_protocol: "local"`, the actor `local-host-admin`, an empty `key_id` and the outcome `allowed` or `denied`.
8. A remote API event always has a non-empty `key_id` and the `wire_protocol` value `http-json` or `grpc-protobuf`. The server never accepts `local` from a request. No key can have the principal `local-host-admin`.

### 6. Limit work before authentication

1. The server reads at most 64 KiB of a request body, also after gRPC decompression. It checks the limit before the digest.
2. The complete header block has a limit of 16 KiB.
3. The server limits connections, requests per second and the time to read a request before it verifies a signature.

The largest valid field is a public key of at most 4096 UTF-8 bytes. The body limit therefore leaves space for new fields and keeps the cost of an unauthenticated request low.

### 7. Keep one state store with one writer

1. Each daemon has one store. gRPC, HTTP/REST and UDS share it.
2. The store is a private directory with mode `0700` and files with mode `0600`. An exclusive `flock` permits one writer.
3. The store contains the key registry, nonces, idempotency records, override and key requests, runs and the audit log.
4. The server syncs a record to disk before the dependent action starts.
5. If the store is full, damaged or unavailable, the server rejects the request before execution.
6. After a restart, the server never repeats a mutation. If it cannot prove a result, it stores `OUTCOME_UNKNOWN`.

Issue #54 selects the file format. A new storage dependency needs a new record.

### 8. Provision the first keys on the host

1. The server imports the first keys from a bootstrap file on the host. No API operation does this step.
2. The file must be a regular `0600` file of up to 64 KiB. Its owner must be the effective user ID (EUID) of the process. The process opens it with `O_NOFOLLOW`.
3. The file contains exactly two Ed25519 public keys with the role `key-admin`, for two different principals.
4. The server imports the file only if fewer than two principals have an active `key-admin` key. It never activates a revoked public key again.
5. The server writes each import to the audit log as `bootstrap.import_keys`. After the import, the registry is authoritative.
6. The host also provisions the HMAC master keys of automation. The API never accepts or returns a symmetric key.

Write access to the host is therefore the trust anchor of the key registry.

### 9. Recover lost administrator keys on the host

If all private keys of the role `key-admin` are lost, the registry still contains the active public keys. The import from decision 8 then does not start. A separate local command replaces the keys:

```bash
georoute --control-plane-recover-keys=/etc/georoute/key-admin-recovery
```

1. The command needs a local shell of the host administrator. It runs as the user of the daemon, with the environment file of the instance. The API and `grctl` have no equivalent.
2. The operator stops the daemon first. The command takes the exclusive `flock` of the state store. If the daemon holds it, the command fails without a change.
3. The file obeys rule 2 of decision 8. It contains at least two fresh Ed25519 public keys with the role `key-admin`, for at least two different principals. The registry must not contain any of these keys, also not as revoked.
4. In one transaction, the command revokes all previous `key-admin` keys, imports the replacement keys and appends the audit record `bootstrap.recover_keys`.
5. If a check fails, the registry stays unchanged. The command records the outcome `denied` and exits with a non-zero code.
6. The command exits before the daemon starts again. It never opens a listener and never starts a run.

The [API reference](../specs/control-plane-api.md#recover-lost-administrator-keys) contains the procedure with its checks.

### 10. Rotate automation keys without downtime

One automation principal can have two active keys. A rotation therefore has a period in which both keys work:

1. A `key-admin` requests a new key with the scheme `hkdf-hmac-sha256`. The request contains no secret.
2. The host administrator supplies the new master key as a `0600` file on the server. A second `key-admin` approves the request, and the server activates the new `key_id`.
3. The operator deploys the same secret as a `0600` file to each automation client.
4. The operator verifies requests with the new `key_id`.
5. One `key-admin` revokes the previous `key_id`.

The overlap needs at least one free slot below the limit of 1000 active keys and pending key requests. If `active + pending == 1000`, `RequestKey` fails closed with `RESOURCE_EXHAUSTED` (HTTP `429`, gRPC `ResourceExhausted`). Operators must keep `active + pending < 1000` or revoke an unused key before they start a rotation.

If the secret file is missing or invalid, the approval fails with `KEY_MATERIAL_UNAVAILABLE` and the previous key stays active. The [API reference](../specs/control-plane-api.md#rotate-an-automation-key) contains the procedure.

## Trust boundaries

The SVG shows five zones: clients, transport guard, authentication and policy, operations interface, and protected execution. A request crosses each boundary only after all checks of the previous zone pass.

![Trust boundaries of the georoute control plane API](../../assets/control-plane-trust-boundaries.svg)

## Consequences

- **Easier:** routing slices stay unchanged. A test can replace `Operations` with a fake implementation.
- **Easier:** a new operation gets the same authentication and policy on each transport.
- **Harder:** the gRPC server must hash the message bytes as received. It must not encode a decoded message again to calculate the digest.
- **Harder:** the server needs durable state. A full disk stops the control plane API, but not the scheduled runs.
- **Harder:** operators cannot put the API behind a proxy that ends TLS.
- **Harder:** each daemon has its own key registry. Operators must revoke a stolen key on each exit node.
- **Maintenance:** maintainers keep the Protobuf files, the OpenAPI document and both reference documents equal.
- **Maintenance:** the `georoute` binary gains the gRPC dependency. The implementation must measure the size difference.
- **Residual risk:** a user with write access to the state directory can change the audit log. The log is append-only for the API, not for the host.

This record adds the trust diagram that [ADR-0006](0006-grctl-operator-cli-architecture.md) requires before its acceptance.

## Alternatives

| Alternative | Reason not chosen |
|---|---|
| Let `internal/controlplane` import `internal/app` | Tier 1 would import Tier 2, and `internal/app` could not start the server without an import cycle |
| Call the target slices directly from the server | A run could bypass the lock, the circuit breaker and `commitPair` |
| Run the server as a separate process | It would need a second protected channel to the daemon, because the daemon holds the country lock |
| Generate the OpenAPI document from annotations | `google/api/annotations.proto` is an external dependency, so `buf lint` could not work offline |
| Use only mTLS | A certificate does not bind the body, the nonce or the `Idempotency-Key` |
| Use Bearer tokens | A stolen token permits any request until it expires |
| Use one `admin` role for keys and audit | The person who manages keys could also be the only reader of the records about these keys. The CLI contract separates `auditor` and `key-admin` |
| Require two principals for a revocation | A stolen key would work until the second approval |
| Keep nonces and idempotency records in memory | A restart would permit a replay or a second execution |

## Evidence

- [ADR-0003](0003-adopt-vertical-slice-package-architecture.md) defines the tiers and the import rules.
- [ADR-0006](0006-grctl-operator-cli-architecture.md) defines the client packages and the transports.
- [grctl CLI reference](../specs/grctl-cli.md) contains the wire protocol, the roles and the exit codes.
- [architecture.go](../../../internal/repoquality/architecture.go) contains `allowedInternalImports()`.
- [app.go](../../../internal/app/app.go) shows the per-country lock and the run function.
- [artifacts.go](../../../internal/app/artifacts.go) contains `commitPair`.
- [frr.go](../../../internal/frr/frr.go) defines `.georoute-frr.lock`.
- [dialogue.go](../../../internal/iosxe/dialogue.go) contains the IOS XE transaction with the revert timer.
- [manifest.go](../../../internal/manifest/manifest.go) implements RFC 8785 canonical JSON.
- [Control plane API reference](../specs/control-plane-api.md) contains the validation commands.
