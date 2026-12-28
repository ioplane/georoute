---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Control plane API reference

This reference is for developers who implement the `georoute` control plane API and for authors of its clients. It defines each operation, header, limit, status and role of the API. Use it to implement a server or a client that meets the contract.

> **Availability:** The `main` branch contains the control plane server (#54, #49, #55) and the operator CLI `grctl` (#60, #61). The server supports HTTP/REST and gRPC over TLS 1.3 and gRPC over UDS. All three listeners are off by default.

Set a positive `--refresh-interval`, `--control-plane-state-dir` and `--control-plane-audience`. Use loopback addresses for `--control-plane-http-addr` and `--control-plane-grpc-addr`. Either TCP listener requires `--control-plane-tls-cert` and `--control-plane-tls-key`. Use `--control-plane-bootstrap-keys` on first start. Set `--control-plane-client-ca` to require client certificates. Stage automation keys in `--control-plane-secrets-dir`.

For UDS alone, set `--control-plane-uds-path` to an absolute path without symlinks. No TLS files are required. On Linux and Darwin the peer UID must match the daemon’s effective UID, even with `--control-plane-uds-mode=0660`. Sign every request. All listeners share keys, rate limits and idempotency records.

[ADR-0007](../adr/0007-control-plane-api-contract.md) gives the reasons for this contract. The words `must`, `must not` and `can` are normative.

## Contract files

| File | Content |
|---|---|
| [control_plane.proto](../../../api/proto/georoute/v1/control_plane.proto) | Service `georoute.v1.ControlPlaneService` with all methods |
| [types.proto](../../../api/proto/georoute/v1/types.proto) | Shared enums, error reasons and the circuit breaker key |
| [run.proto](../../../api/proto/georoute/v1/run.proto) | Health, status, runs, prefixes and targets |
| [breaker.proto](../../../api/proto/georoute/v1/breaker.proto) | Baselines, decisions and override requests |
| [auth.proto](../../../api/proto/georoute/v1/auth.proto) | Principal and keys |
| [audit.proto](../../../api/proto/georoute/v1/audit.proto) | Audit records |
| [event.proto](../../../api/proto/georoute/v1/event.proto) | Events of the server stream |
| [buf.yaml](../../../api/proto/buf.yaml) | Lint and compatibility rules |
| [georoute.yaml](../../../api/openapi/georoute.yaml) | OpenAPI 3.2.1 document for HTTP/REST |

The Protobuf files are the source of truth. If two files differ, the implementation must not ship until the maintainers correct the difference.

## Trust boundaries

The SVG shows five zones, from Zone C0 to Zone C4:

- **Zone C0:** operators with `grctl` and automation jobs.
- **Zone C1:** the transport guard with TLS 1.3, optional mutual TLS (mTLS), the local Unix domain socket (UDS) and the load limits.
- **Zone C2:** the signed envelope, the replay guard, role-based access control (RBAC), separation of duties (SoD) and idempotency.
- **Zone C3:** the interface `Operations` between `internal/controlplane` and `internal/app`.
- **Zone C4:** locks, the circuit breaker, `commitPair` and the target transactions.

![Trust boundaries of the georoute control plane API](../../assets/control-plane-trust-boundaries.svg)

## Transports

| Transport | Address example | `wire_protocol` | Operations |
|---|---|---|---|
| gRPC over TLS | `grpcs://127.0.0.1:8443` | `grpc-protobuf` | All |
| HTTP/REST over TLS | `https://[::1]:8444` | `http-json` | All unary operations |
| gRPC over UDS | `unix:///run/georoute/control.sock` | `grpc-protobuf` | All |

- The server must set `wire_protocol` from the transport. The value `local` is only for [local host events](#audit-records). The server must never accept it from a request.
- The server must set `MinVersion` and `MaxVersion` to `tls.VersionTLS13`. It must not accept early data or cleartext.
- If the operator configures a client CA, the server must require and verify a client certificate.
- The socket must have mode `0660` or `0600`. The server must check the peer credentials of each connection.
- A client certificate and peer credentials never replace the request signature.
- The server must not send redirects.

## Request processing

The server must make the checks in this order. A failed check stops the request.

```mermaid
sequenceDiagram
    participant C as Client
    participant T as Transport guard
    participant P as Auth and policy
    participant S as State store
    participant A as internal/app
    C->>T: Request over TLS 1.3 or UDS
    T->>T: Check connection, rate, header and body limits
    T->>P: Received bytes and headers
    P->>P: Reject duplicate, missing or malformed headers
    P->>P: Hash the body and build the canonical request
    P->>P: Check the key, scheme, time window and signature
    P->>S: Register the key identifier and nonce atomically
    P->>P: Decode and validate the typed request
    P->>P: Check RBAC and SoD
    alt Denied
        P->>S: Append the denial to the audit log
        P->>C: 403 or PermissionDenied
    else Read
        P->>A: Call Operations
        A->>C: Result
    else New mutation
        P->>S: Create the idempotency record and the audit record
        P->>A: Call Operations
        A->>S: Store the result
        S->>C: Result
    else Complete mutation, same request
        S->>C: Stored response
    else Conflict
        P->>C: 409, Aborted or FailedPrecondition
    end
```

- The server checks the state of an object, for example `pending`, only after it reads the idempotency record. A retry of a complete approval therefore returns the stored response.
- An unknown key, a revoked key and an incorrect signature must give the same response with the reason `AUTHENTICATION_FAILED`.
- An authentication failure increments a metric. It does not create an audit record, because an anonymous client could fill the log.

## Operations

"Every role" means `viewer`, `operator`, `approver`, `auditor` and `key-admin`. The full method name is `georoute.v1.ControlPlaneService.<METHOD>`.

| Method | HTTP/REST | `grctl` command | Roles | Mutation |
|---|---|---|---|---|
| `GetHealth` | `GET /v1/health` | `health` | Every role | No |
| `GetStatus` | `GET /v1/status` | `status` | Every role | No |
| `GetPrincipal` | `GET /v1/auth/whoami` | `auth whoami`, `auth test` | Every role | No |
| `StartRun` | `POST /v1/runs` | `run` | `operator` | Yes |
| `GetRun` | `GET /v1/runs/{run_id}` | `run --wait` | `operator` | No |
| `ListPrefixes` | `GET /v1/prefixes` | `prefixes` | Every role | No |
| `ListBreakerBaselines` | `GET /v1/breaker/baselines` | `breaker list` | Every role | No |
| `GetBreakerBaseline` | `GET /v1/breaker/baselines/{country}/{target}/{instance}/{family}/{policy}` | `breaker show` | Every role | No |
| `ListBreakerRequests` | `GET /v1/breaker/requests` | None | `operator`, `approver` | No |
| `RequestBreakerOverride` | `POST /v1/breaker/overrides` | `breaker request-override` | `operator` | Yes |
| `GetBreakerOverride` | `GET /v1/breaker/overrides/{request_id}` | None | `operator`, `approver` | No |
| `ApproveBreakerOverride` | `POST /v1/breaker/overrides/{request_id}/approve` | `breaker approve-override` | `approver` | Yes, SoD |
| `RejectBreakerOverride` | `POST /v1/breaker/overrides/{request_id}/reject` | None | `approver` | Yes |
| `ListTargets` | `GET /v1/targets` | `targets list` | Every role | No |
| `GetTarget` | `GET /v1/targets/{target_id}` | `targets show` | Every role | No |
| `ListAuditRecords` | `GET /v1/audit` | `audit` | `auditor` | No |
| `ListKeys` | `GET /v1/keys` | `keys list` | `auditor`, `key-admin` | No |
| `RequestKey` | `POST /v1/keys` | `keys request-add` | `key-admin` | Yes |
| `GetKeyRequest` | `GET /v1/key-requests/{request_id}` | None | `auditor`, `key-admin` | No |
| `ApproveKey` | `POST /v1/key-requests/{request_id}/approve` | `keys approve-add` | `key-admin` | Yes, SoD |
| `RevokeKey` | `POST /v1/keys/{key_id}/revoke` | `keys revoke` | `key-admin` | Yes |
| `WatchEvents` | None, gRPC only | `watch` | Every role | No |

The service has 22 methods. HTTP/REST serves 21 of them. `ListBreakerRequests`, `GetBreakerOverride`, `RejectBreakerOverride` and `GetKeyRequest` have no `grctl` command in the first version.

### Accepted requests

Three operations return `202` in HTTP/REST. The response contains a `Location` header with the relative address of the current state:

| Operation | `Location` | Operation that reads the state |
|---|---|---|
| `StartRun` | `/v1/runs/{run_id}` | `GetRun` |
| `RequestBreakerOverride` | `/v1/breaker/overrides/{request_id}` | `GetBreakerOverride` |
| `RequestKey` | `/v1/key-requests/{request_id}` | `GetKeyRequest` |

- gRPC has no `Location`. The client uses `run_id` or `request_id` from the response message.
- The server must keep an override request for at least 24 hours after its final state. It must keep each key record permanently.
- After the approval, `GetKeyRequest` returns the assigned `key_id`. The server must never assign the `key_id` value `requests`.

### Operation rules

- `StartRun` returns `202` after the server stores the run. `GetRun` returns the result of the cycle.
- `Run.failure_reason` contains the cause in the states `blocked` and `failed`. After a circuit breaker block, it is `BREAKER_BLOCKED`.
- `RequestBreakerOverride` accepts only the digest of the last blocked candidate. Another digest gives `CANDIDATE_MISMATCH`.
- An override must not bypass `corrupt_baseline`, `family_mismatch` or an empty target. Such a request gives `OVERRIDE_FORBIDDEN`.
- An override request expires 15 minutes after its creation, also after an approval. Start a run before `expires_at` to use the approval.
- `internal/app` consumes an approval before the target commit. An approval works once.
- For `ed25519`, `RequestKey` requires `public_key` with at most 4096 UTF-8 bytes. The server must reject a longer value and each control character, including U+0080 to U+009F.
- The OpenAPI keyword `maxLength` counts Unicode code points. The server must therefore check the byte length separately.
- For `hkdf-hmac-sha256`, `RequestKey` must not contain `public_key`. The roles `approver` and `key-admin` are invalid. The host supplies the secret before the approval.
- A principal has one role and can have several active keys. A request with another role for this principal gives `ALREADY_EXISTS`.
- The principal `local-host-admin` is reserved. The server must reject it as `subject` and in each key file on the host.
- A key request expires after 15 minutes. `GetKeyRequest` and `ListKeys` show it in the state `pending`, so the second principal can check it before the approval.
- `RevokeKey` takes effect immediately. The server must also close each open stream of this key.

### Pagination

| Operation | `limit` | Default | Order |
|---|---:|---:|---|
| `ListPrefixes` | 1 to 1000 | 100 | Order of the snapshot |
| `ListAuditRecords` | 1 to 1000 | 100 | Newest `recorded_at` first |
| `ListBreakerRequests` | 1 to 500 | 100 | Newest `requested_at` first |
| `ListKeys` | 1 to 500 | 100 | Newest `created_at` first |

- `cursor` is an opaque value from `next_cursor`. An empty `next_cursor` marks the last page. `grctl` sends `--page-token` as `cursor`.
- `next_cursor` is always present, uses `snake_case` and is never `null`. This is an intentional difference from the form `nextCursor: null`. It keeps the JSON and proto3 schemas equal without a nullable wrapper.
- Items with an equal time must have a stable order. The server must not skip or repeat an item between pages.
- A client must read pages until `next_cursor` is empty. The server must never truncate a list silently.
- The other filters must stay equal between pages. Otherwise, the server returns `CURSOR_INVALID`.
- Each page of `ListPrefixes` has the same `run_id`. If the server no longer has this snapshot, it returns `CURSOR_INVALID`.
- `ListBreakerBaselines` and `ListTargets` have no pages, because the daemon configuration defines their items. Each list has at most 1000 items. If the configuration defines more, the daemon must not start.

### Event stream

- `WatchEvents` authenticates one request when the stream opens. The nonce and time rules apply to this request.
- Events have the types `cycle`, `breaker`, `target` and `key`. The stream starts with new events and has no replay.
- The country filter applies to `cycle`, `breaker` and `target`. Key events contain only `key_id` and `state` and pass every country filter.
- If a client reads too slowly, the server closes the stream with `ResourceExhausted`. It must not drop an event silently.
- A key event contains only the key identifier and the state, because a `viewer` can read it.

### Audit records

The audit log contains remote API events and local host events. A local host event comes from a command on the host, not from a request.

| Field | Remote API event | Local host event |
|---|---|---|
| `wire_protocol` | `http-json` or `grpc-protobuf` | `local` |
| `actor` | Principal that signed the request | `local-host-admin` |
| `key_id` | Always non-empty | Always present, empty string `""` |
| `operation` | Full Protobuf method name | `bootstrap.import_keys` or `bootstrap.recover_keys` |
| `action` | Name of the mutation, absent for another denied operation | Equal to `operation` |
| `outcome` | `started`, `succeeded`, `failed` or `denied` | `allowed` or `denied` |

```json
{"record_id":"3f1c6a52-8d0e-4c1b-9a77-5b2e4d6f8091","recorded_at":"2026-12-28T12:00:00Z","actor":"local-host-admin","key_id":"","action":"bootstrap.recover_keys","operation":"bootstrap.recover_keys","outcome":"allowed","request_id":"c2d4e6f8-1a3b-4c5d-8e7f-9a0b1c2d3e4f","wire_protocol":"local"}
```

- The field `actor` contains the principal of the event. The filter `actor=local-host-admin` selects all local host events.
- The outcome `allowed` means that the registry change and the audit record are in one transaction.
- If the process cannot open the state store, it cannot write a record. It must print the error and exit with a non-zero code.

## Authentication

The [grctl CLI reference](grctl-cli.md#signed-request) defines the canonical request, the [body digest](grctl-cli.md#body-digest), the `SSHSIG` data and the HKDF parameters. This section lists the wire values.

| HTTP header | gRPC metadata key | Value | Presence |
|---|---|---|---|
| `X-Georoute-Key-Id` | `x-georoute-key-id` | `^[a-z0-9][a-z0-9_-]{0,63}$` | Required |
| `X-Georoute-Auth-Scheme` | `x-georoute-auth-scheme` | `ed25519` or `hkdf-hmac-sha256` | Required |
| `X-Georoute-Timestamp` | `x-georoute-timestamp` | RFC 3339 UTC time with seconds precision and the suffix `Z` | Required |
| `X-Georoute-Nonce` | `x-georoute-nonce` | 32 lowercase hexadecimal characters | Required |
| `X-Georoute-Salt` | `x-georoute-salt` | 32 lowercase hexadecimal characters | Required for `hkdf-hmac-sha256`, forbidden for `ed25519` |
| `X-Georoute-Signature` | `x-georoute-signature` | 128 hexadecimal characters for `ed25519`, 64 for `hkdf-hmac-sha256` | Required |
| `Idempotency-Key` | `idempotency-key` | UUID as 36 lowercase characters | Required for a mutation, forbidden for other operations |

- The server must count the values of each name before it reads one. It must reject a duplicate and must not join values.
- The signed `operation` contains the request target exactly as received, before any normalization.
- The gRPC server must hash the received message bytes. It must not serialize the message again.
- The server must take `audience`, the principal and the permitted scheme from its own data.
- The server must compare an HMAC in constant time.

### Replay protection

- The time window is 60 seconds in each direction.
- The server must check and register `(key_id, nonce)` in one atomic operation, after the signature check and before a handler.
- A registered pair gives the reason `NONCE_REUSED` with `401` or `Unauthenticated`.
- The server must keep each pair for at least 120 seconds, also across a restart.

### Idempotency

The record scope is `(principal_id, audience, operation, idempotency_key)`. In this scope, `operation` is the full Protobuf method name. The record binds `body_sha256`, the signed `operation` and `wire_protocol`.

| State of the record | Result | HTTP status | gRPC status |
|---|---|---:|---|
| New | The server executes the mutation | Status of the result | Status of the result |
| Complete, same request | Stored response | Stored status | Stored status |
| In progress, same request | `IDEMPOTENCY_IN_PROGRESS` | `409` | `Aborted` |
| Complete or in progress, different request | `IDEMPOTENCY_KEY_REUSED` | `409` | `FailedPrecondition` |
| Result not provable after a restart | `OUTCOME_UNKNOWN` | `500` | `Internal` |

- A request with another `wire_protocol` is a different request. gRPC over TLS and gRPC over UDS have the same value.
- The server must keep a complete record for at least 24 hours. It must not delete a record in progress.
- For `StartRun`, the mutation is complete when the server stores the run. A retry returns the same `run_id`.
- If a restart interrupts a run and the result is not provable, the run gets the state `failed` and the reason `OUTCOME_UNKNOWN`.

## RBAC and SoD

| Permission | `viewer` | `operator` | `approver` | `auditor` | `key-admin` |
|---|---|---|---|---|---|
| Health, status, prefixes, baselines, targets, events, identity | Yes | Yes | Yes | Yes | Yes |
| Start and read runs | No | Yes | No | No | No |
| Read override requests | No | Yes | Yes | No | No |
| Request an override | No | Yes | No | No | No |
| Approve or reject an override | No | No | Yes | No | No |
| Read the audit log | No | No | No | Yes | No |
| Read keys | No | No | No | Yes | Yes |
| Request, approve or revoke a key | No | No | No | No | Yes |

- An operation without a rule in this table is denied.
- For `ApproveBreakerOverride` and `ApproveKey`, the approver must not be the requester. The result is `SOD_SAME_PRINCIPAL`.
- The server compares principals. Two keys of one principal do not satisfy SoD.
- `RevokeKey` and `RejectBreakerOverride` need one principal, because they only remove a permission.
- An automation principal must not have the role `approver` or `key-admin`.
- gRPC, HTTP/REST and UDS must call the same authorization function.

## Limits

| Limit | Value | Result above the limit |
|---|---:|---|
| Request body or gRPC message after decompression | 64 KiB | `PAYLOAD_TOO_LARGE` |
| Header block or metadata | 16 KiB | The server closes the connection or the stream |
| Response message | 32 MiB | The server must return a smaller page |
| Time to read one request | 10 s | The server closes the connection |
| Time to process one unary request | 30 s | `DEADLINE_EXCEEDED` |
| Open connections | 128 | The server closes the new connection |
| Requests of one principal | 20 per second | `RESOURCE_EXHAUSTED` |
| Open event streams of one principal | 4 | `RESOURCE_EXHAUSTED` |
| Registered nonces | 65536 | `UNAVAILABLE` |
| Idempotency records | 65536 | `UNAVAILABLE` |
| Active keys and pending key requests | 1000 | `RESOURCE_EXHAUSTED` |
| Public key | 4096 UTF-8 bytes | `INVALID_ARGUMENT` |
| Configured targets | 1000 | The daemon does not start |
| Configured circuit breaker keys | 1000 | The daemon does not start |

Revoked keys and expired key requests do not count against the limit of keys, so they cannot block a rotation.

An overlap rotation needs at least one free slot below the limit of 1000 active keys and pending key requests. The previous key keeps its slot until its revocation. If `active + pending == 1000`, `RequestKey` fails closed with `RESOURCE_EXHAUSTED` (HTTP `429`, gRPC `ResourceExhausted`). Operators must keep `active + pending < 1000` or revoke an unused key before they start a rotation.

One principal can use at most one quarter of the nonces and of the idempotency records. Above this quota, the server returns `RESOURCE_EXHAUSTED`. An implementation can reduce a limit. An increase needs a change to this document.

## State store and first keys

- Each daemon has one store with one writer. All transports share it.
- The store directory has mode `0700`. Its files have mode `0600`. An exclusive `flock` prevents a second writer.
- The server must sync a nonce, an idempotency record and an audit record to disk before the dependent action.
- If the store is full, damaged or unavailable, the server must reject the request with `UNAVAILABLE`.
- The first two `key-admin` keys come from a bootstrap file on the host. The [ADR](../adr/0007-control-plane-api-contract.md#8-provision-the-first-keys-on-the-host) defines the file rules.
- The host provisions the HMAC keys of automation. The API never accepts or returns them.
- Use the same JSON format for bootstrap and recovery. The root object has one member, `keys`, an array of objects. Each entry requires `key_id`, `principal`, `role` (`key-admin`), `auth_scheme` (`ed25519`) and `public_key` (one OpenSSH public key). Use a unique key ID and public key for each entry. The parser rejects duplicate and unknown members.
- Set `StoreOptions.SecretsDir` to the host directory for incoming automation keys. Write 64 hexadecimal digits and an optional final LF to `<request_id>.key`. Approval copies the key to `<storeDir>/secrets/<key_id>.key`. Revocation removes this copy. The host administrator controls the input file.

The host owns the trust boundary for the registry. Restrict the state directory to the daemon user with mode `0700`. The store holds an exclusive lock on `.control-plane.lock`. It commits the registry and the pending local audit event to `state.json` together. On restart it completes the event in `audit.ndjson` and marks interrupted mutations as `outcome_unknown`. The snapshot limit is 128 MiB. A failed commit stops further requests until the store reopens.

Each transport adapter derives the method and signed target from the same route. It passes the original body to `VerifyAndAuthorizeRole`. For approvals, load the requester from the stored request. Only use the returned principal for registry changes. Call `BeginIdempotency` before checking mutable resource state and `CompleteIdempotency` before sending the response.

### Recover lost administrator keys

Use this procedure if all private keys of the role `key-admin` are lost. The registry still contains the active public keys, so the normal import does not start. The procedure needs a local shell of the host administrator.

> **Warning:** The command revokes all previous `key-admin` keys. The control plane API and the periodic runs of this daemon stop until step 5.

1. Stop the daemon, for example the instance `georoute@uz`. In daemon mode, its timer is already disabled:

   ```bash
   sudo systemctl stop georoute@uz.service
   ```

2. Prepare a replacement file with at least two fresh Ed25519 public keys of the role `key-admin`. The keys must belong to at least two different principals.

3. Install the file with mode `0600`. The owner must be the user that runs the command:

   ```bash
   sudo install -m 0600 key-admin-recovery /etc/georoute/key-admin-recovery
   ```

4. Run the recovery command as the user of the daemon, with the environment file of the instance:

   ```bash
   sudo systemd-run --wait --pipe --property=EnvironmentFile=/etc/georoute/uz.env -- \
     /usr/local/bin/georoute --control-plane-recover-keys=/etc/georoute/key-admin-recovery
   ```

   Expected result: exit code `0`. The command starts no server and no run.

5. Start the daemon:

   ```bash
   sudo systemctl start georoute@uz.service
   ```

6. Check that a new key works:

   ```bash
   grctl --context=lab-key-admin auth whoami
   ```

   Expected result: the role `key-admin` and the new `key_id`.

7. Check the audit record with a principal of the role `auditor`:

   ```bash
   grctl --context=lab-auditor audit --action=bootstrap.recover_keys
   ```

   Expected result: one record with the outcome `allowed` and the `wire_protocol` value `local`.

The command obeys these rules:

- It must take the exclusive `flock` of the state store without a wait. If another process holds the lock, it must fail without a change.
- It must open the file with `O_NOFOLLOW`. The file must be regular, have mode `0600`, belong to the EUID of the process and have at most 64 KiB.
- It must reject a public key that is in the registry in any state, and a principal that has an active key with another role.
- It must revoke all previous `key-admin` keys, import the new keys and append the audit record in one transaction.
- If a check fails after it takes the lock, it must keep the registry unchanged, record the outcome `denied` and exit with a non-zero code.

### Rotate an automation key

Both keys work during the rotation, so the automation has no downtime. The API carries only the key metadata. The secret moves only through protected files.

Before step 1, make sure that `active + pending < 1000`. The new key needs one free slot while the previous key is active. If `active + pending == 1000`, `RequestKey` fails closed with `RESOURCE_EXHAUSTED` (HTTP `429`, gRPC `ResourceExhausted`), and the previous key stays active. In this case, revoke an unused key first.

1. Request a key for the same principal and role. Use the first `key-admin`:

   ```bash
   grctl keys request-add --subject=ci-deploy --role=operator --auth-scheme=hkdf-hmac-sha256 --reason='Planned rotation'
   ```

2. On the server, write the new master key as `<REQUEST_ID>.key` to the directory of the automation secrets. The file obeys the mode, owner and `O_NOFOLLOW` rules of the recovery file. Its limit is 65 bytes.

3. Approve the request with the second `key-admin` before the 15 minutes expire:

   ```bash
   grctl --context=lab-key-admin keys approve-add "$REQUEST_ID" --reason='Planned rotation'
   ```

   Expected result: the new `key_id` is active. The previous `key_id` is also active.

4. Deploy the same secret as a `0600` file to each automation client. Set the new `key_id` there.

5. Check each client with the new key:

   ```bash
   grctl --context=ci-deploy auth whoami
   ```

   Expected result: the new `key_id`.

6. Revoke the previous key. One `key-admin` is sufficient:

   ```bash
   grctl keys revoke "$PREVIOUS_KEY_ID" --reason='Rotation complete'
   ```

If the secret file is missing, unsafe or malformed, the approval gives `KEY_MATERIAL_UNAVAILABLE`. The request stays `pending`, and the previous key stays active.

## JSON mapping

HTTP/REST does not use the default Protobuf JSON mapping. These rules apply:

- Member names equal the Protobuf field names in `snake_case`.
- A request body contains the fields of the request message that are not in the path or in the query.
- If the only field of a response message is a singular message field, the body is that message. Otherwise, the body is the response message. A `repeated` field always keeps its name.
- The path parameter `target_id` is the field `target` of `GetTargetRequest`.
- The path of `GetBreakerBaseline` contains the five fields of `BreakerKey`.
- The server omits a field without a value. Two fields are exceptions and are always present: `next_cursor` and `AuditRecord.key_id`. Without a value, each of them is an empty string.
- The server must reject duplicate and unknown members, invalid UTF-8 and data after the JSON object.
- Times are RFC 3339 strings in UTC with seconds precision. Address counts are decimal strings.

| Enum | JSON value | Example |
|---|---|---|
| `ErrorReason` | Name without the prefix | `ERROR_REASON_NOT_FOUND` is `NOT_FOUND` |
| `BreakerReason` | Name without the prefix, in lowercase | `BREAKER_REASON_COLD_START` is `cold_start` |
| Each other enum | Name without the prefix, in lowercase, with `-` instead of `_` | `TARGET_KIND_GOBGP_FEED` is `gobgp-feed` |

A value with the suffix `_UNSPECIFIED` never appears in JSON. In a gRPC request, it means "no filter" for a filter and is invalid for a required field. In `RequestKeyRequest.auth_scheme`, it selects `ed25519`.

## Errors

HTTP/REST returns an RFC 9457 document with the type `application/problem+json`. gRPC returns the status and one detail message `georoute.v1.ErrorDetail`. Both contain the same `reason` and `request_id`.

```json
{"type":"urn:georoute:problem:sod-same-principal","title":"Forbidden","status":403,"detail":"approval by the requester is not permitted","instance":"urn:uuid:0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","reason":"SOD_SAME_PRINCIPAL","request_id":"0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968"}
```

- `type` is `urn:georoute:problem:` and the reason in lowercase with hyphens.
- `request_id` identifies the failed HTTP or gRPC request. The path parameter `{request_id}` identifies an override request or a key request.
- `detail` must not contain a secret, a signature, a rejected value or internal error text.

### Field errors

If the server can name the invalid fields, a response with `400` or `InvalidArgument` contains the list `errors`. The list has 1 to 32 items of the type `FieldViolation`. It is equal in `ProblemDetails` and in `ErrorDetail`. Other responses do not contain it.

| Member | Content | Limit |
|---|---|---:|
| `field` | Path in `snake_case`, for example `key.country`, or the name of a header or a query parameter. `body` stands for the complete message | 128 characters |
| `code` | Stable machine-readable code | 64 characters |
| `message` | Explanation for a person | 256 characters |

| Code | Meaning |
|---|---|
| `REQUIRED` | The field is missing |
| `FORBIDDEN` | The field is not permitted in this request |
| `INVALID_FORMAT` | The value does not have the required form |
| `INVALID_VALUE` | The value is not in the permitted set |
| `OUT_OF_RANGE` | The number or the time is outside the limits |
| `TOO_LONG` | The value is longer than the limit |
| `DUPLICATE` | The field occurs more than once |
| `UNKNOWN` | The object contains an unknown member. `field` names the object, not the member |

```json
{"type":"urn:georoute:problem:invalid-argument","title":"Bad Request","status":400,"detail":"the request has invalid fields","instance":"urn:uuid:0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","reason":"INVALID_ARGUMENT","request_id":"0b0f1c52-6a53-4f3f-8f0e-2d1c3b4a5968","errors":[{"field":"key.country","code":"INVALID_FORMAT","message":"must be two uppercase ASCII letters"},{"field":"reason","code":"REQUIRED","message":"must not be empty"}]}
```

- `message` must not contain the rejected value or the name of an unknown member.
- If a request has more than 32 invalid fields, the server returns the first 32.
- A client must accept an unknown `code`. A new code is a minor change.

### Error reasons

The exit codes are the codes of [`grctl`](grctl-cli.md#exit-codes).

| Reason | HTTP status | gRPC status | Exit code |
|---|---:|---|---:|
| `INVALID_ARGUMENT`, `IDEMPOTENCY_KEY_INVALID`, `CURSOR_INVALID` | `400` | `InvalidArgument` | `2` |
| `CONTENT_ENCODING_FORBIDDEN` | `400` | None | `2` |
| `AUTHENTICATION_FAILED`, `NONCE_REUSED` | `401` | `Unauthenticated` | `3` |
| `PERMISSION_DENIED`, `SOD_SAME_PRINCIPAL` | `403` | `PermissionDenied` | `3` |
| `NOT_FOUND` | `404` | `NotFound` | `4` |
| `ALREADY_EXISTS` | `409` | `AlreadyExists` | `4` |
| `RUN_IN_PROGRESS`, `IDEMPOTENCY_IN_PROGRESS` | `409` | `Aborted` | `4` |
| `IDEMPOTENCY_KEY_REUSED` | `409` | `FailedPrecondition` | `4` |
| `REQUEST_NOT_PENDING`, `REQUEST_EXPIRED`, `CANDIDATE_MISMATCH`, `OVERRIDE_FORBIDDEN`, `BREAKER_BLOCKED`, `KEY_MATERIAL_UNAVAILABLE` | `412` | `FailedPrecondition` | `4` |
| `PAYLOAD_TOO_LARGE` | `413` | `ResourceExhausted` | `1` |
| `UNSUPPORTED_MEDIA_TYPE` | `415` | None | `1` |
| `RESOURCE_EXHAUSTED` | `429` | `ResourceExhausted` | `1` |
| `INTERNAL`, `OUTCOME_UNKNOWN` | `500` | `Internal` | `1` |
| `UNAVAILABLE` | `503` | `Unavailable` | `1` |
| `DEADLINE_EXCEEDED` | `504` | `DeadlineExceeded` | `5` |

In the first version, `BREAKER_BLOCKED` appears only in `Run.failure_reason`. `grctl run --wait` maps this field with the same table.

## Compatibility

- A minor change can add an operation, an optional field or an enum value. A client must accept unknown response fields.
- Never change the number, type or meaning of a Protobuf field. Reserve the number of a removed field.
- A breaking change needs the package `georoute.v2` and the path prefix `/v2`.

## Examples

These examples show the contract. They work after the implementation is complete.

Read the status over HTTP/REST. The nonce and the time are test values:

```text
GET /v1/status?country=UZ HTTP/1.1
Host: control-plane.example.invalid:8443
X-Georoute-Key-Id: op-alice-2026
X-Georoute-Auth-Scheme: ed25519
X-Georoute-Timestamp: 2026-12-28T12:00:00Z
X-Georoute-Nonce: 000102030405060708090a0b0c0d0e0f
X-Georoute-Signature: <SIGNATURE>
```

Body of `POST /v1/runs`:

```json
{"country":"UZ","target":"frr","dry_run":true,"reason":"Check the new source"}
```

The same operation with `grctl`:

```bash
grctl run --country=UZ --target=frr --dry-run --reason='Check the new source'
```

## Validation

Run each command from the repository root in a container that contains the tool.

1. Check the Protobuf files. The command needs no network:

   ```bash
   buf lint api/proto
   ```

2. Check the wire compatibility with the branch `main`. Start with the first change after the files are in `main`:

   ```bash
   buf breaking api/proto --against '.git#branch=main,subdir=api/proto'
   ```

3. Check the OpenAPI document with a validator that supports OpenAPI 3.2:

   ```bash
   openapi-spec-validator api/openapi/georoute.yaml
   ```

4. Check the repository policy in the [development container](../../../Containerfile.dev):

   ```bash
   go run ./cmd/repoquality
   ```

Expected result: each command exits with code `0`.

The implementation must also pass the [authentication tests](grctl-cli.md#authentication-tests) on gRPC, HTTP/REST and UDS.

## Related documents

- [ADR-0007: Expose the control plane through one Protobuf contract, two transports and one policy path](../adr/0007-control-plane-api-contract.md)
- [ADR-0006: Build the operator CLI grctl as a separate binary over one Protobuf contract](../adr/0006-grctl-operator-cli-architecture.md)
- [grctl CLI reference](grctl-cli.md)
- [Circuit breaker contract](../circuit-breaker.md)
- [Security threat model](../security/threat-model.md)
- [Glossary](../glossary.md)
