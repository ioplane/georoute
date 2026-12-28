---
owner: "@dantte-lp"
last_reviewed: "2026-12-28"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# grctl CLI reference

This reference is for developers who implement `grctl` and for operators who will control `georoute` with it. It defines every command, flag, configuration key, exit code and security rule of the command-line interface (CLI). Use it to implement the CLI or to write automation against a stable contract.

> **Availability:** `grctl` is not available yet. This document is the contract from issue #59. Issues #60 and #61 implement it. The remote commands also need the control plane server from issues #54, #49 and #55. Until then, use the [`georoute` CLI](../configuration.md).

[ADR-0006](../adr/0006-grctl-operator-cli-architecture.md) gives the reasons for this contract. The words `must`, `must not` and `can` are normative.

## Terms

| Term | Meaning |
|---|---|
| Control plane API | Remote interface of `georoute` over gRPC and HTTP/REST. The [contract](control-plane-api.md) comes from issue #48 |
| Context | Named set of connection settings in the `grctl` configuration file |
| Principal | Authenticated operator or automation identity |
| Mutation | Command that changes server state |
| Audience | Name of the server for which a client signs a request |
| RBAC | Role-based access control |
| SoD | Separation of duties. Two different principals complete one operation |
| UDS | Unix domain socket |
| mTLS | Mutual TLS. The client also presents a certificate |
| Key identifier | Name of one registered key of a principal |
| KDF | Key derivation function |

## Architecture

```mermaid
flowchart LR
    Operator["Operator"] --> CLI["grctl"]
    Job["Automation job"] --> CLI
    CLI --> Offline["Offline commands: manifest verify, diff"]
    Offline --> Files["Local files"]
    CLI -->|"gRPC, TLS 1.3"| Auth["Shared authorization: RBAC and SoD"]
    CLI -->|"HTTP/REST, TLS 1.3"| Auth
    CLI -->|"gRPC over a local UDS"| Auth
    Auth --> Service["georoute control plane"]
    Service --> Audit["Audit log"]
```

The next diagram, `threat-model-boundaries.svg`, shows the current trust zones of `georoute`, Zone 0 to Zone 3. Zone 2 contains the signed manifest that `grctl manifest verify` reads.

![Trust boundaries of georoute](../../assets/threat-model-boundaries.svg)

The second diagram, `control-plane-trust-boundaries.svg`, shows the control plane zones, Zone C0 to Zone C4. `grctl` is in Zone C0. The [threat model](../security/threat-model.md#control-plane-api-trust-boundary) describes each zone.

![Trust boundaries of the georoute control plane API](../../assets/control-plane-trust-boundaries.svg)

## Command tree

```text
grctl status
grctl health
grctl run
grctl watch
grctl prefixes
grctl breaker list
grctl breaker show <KEY>
grctl breaker request-override <KEY>
grctl breaker approve-override <REQUEST_ID>
grctl targets list
grctl targets show <TARGET>
grctl audit
grctl keys list
grctl keys request-add
grctl keys approve-add <REQUEST_ID>
grctl keys revoke <KEY_ID>
grctl manifest verify
grctl diff
grctl context list
grctl context use <NAME>
grctl context set <NAME>
grctl context show [NAME]
grctl context delete <NAME>
grctl auth status
grctl auth whoami
grctl auth test
grctl completion <bash|zsh|fish>
grctl version
```

- `grctl` rejects unknown commands, unknown flags and additional arguments with exit code `2`.
- `--help` works on each command and exits with code `0`.

## Global flags

These flags apply to each command that uses the setting. An empty variable counts as not set.

| Flag | Environment variable | Default | Constraint | Purpose |
|---|---|---|---|---|
| `--config` | `GRCTL_CONFIG` | `~/.config/grctl/config.toml` | Regular `0600` file up to 64 KiB | Selects the configuration file |
| `--context` | `GRCTL_CONTEXT` | `active_context` from the file | Existing context name | Selects the context for one call |
| `--endpoint` | `GRCTL_ENDPOINT` | None | `grpcs://`, `https://` or `unix://` address | Selects the server and the transport |
| `--audience` | `GRCTL_AUDIENCE` | None | 1 to 253 printable ASCII characters | Names the server in signed requests |
| `--ca-file` | `GRCTL_CA_FILE` | None | PEM file up to 256 KiB | Pins the certificate authority (CA) |
| `--client-cert-file` | `GRCTL_CLIENT_CERT_FILE` | None | PEM file up to 64 KiB, only with the key file | Supplies the mTLS certificate |
| `--client-key-file` | `GRCTL_CLIENT_KEY_FILE` | None | Regular `0600` file up to 64 KiB | Supplies the mTLS private key |
| `--auth` | `GRCTL_AUTH` | `operator` | `operator` or `automation` | Selects the authentication method |
| `--principal` | `GRCTL_PRINCIPAL` | None | `^[a-z0-9][a-z0-9_-]{0,63}$` | Names the principal |
| `--key-id` | `GRCTL_KEY_ID` | None | `^[a-z0-9][a-z0-9_-]{0,63}$` | Names the registered key that signs the request |
| `--identity-fingerprint` | `GRCTL_IDENTITY_FINGERPRINT` | None | `SHA256:<BASE64>` | Selects the Ed25519 key in `ssh-agent` |
| `--identity-file` | `GRCTL_IDENTITY_FILE` | None | Encrypted regular `0600` file up to 64 KiB | Supplies the fallback Ed25519 key |
| `--hmac-key-file` | `GRCTL_HMAC_KEY_FILE` | None | Regular `0600` file up to 65 bytes, 64 hexadecimal characters and an optional LF | Supplies the automation key |
| `--timeout` | `GRCTL_TIMEOUT` | `30s` | From `1s` to `1h` | Limits the complete command |
| `--output`, `-o` | `GRCTL_OUTPUT` | `table` | `table`, `json` or `yaml` | Selects the output mode |

- The endpoint scheme selects the transport. `grpcs://` and `unix://` use gRPC. `https://` uses HTTP/REST.
- A remote command requires `--endpoint`, `--audience`, `--principal` and `--key-id` from any configuration source.
- The [file size limits](#file-size-limits) apply to each file flag.
- `grpcs://` and `https://` also require `--ca-file`.
- `unix://` requires an absolute path, for example `unix:///run/georoute/control.sock`.
- `GRCTL_COUNTRY` is the environment variable for the `--country` flag of the remote commands.
- `SSH_AUTH_SOCK`, `unix://` and peer credentials are Unix interfaces. On Windows, `grctl` must reject them with code `2` until issue #60 defines an equivalent.
- `grctl` rejects `http://`, `grpc://` and user information in the endpoint.
- No flag or variable accepts a key, a passphrase or a token as its value.

## Remote commands

Each command in this section calls the control plane API. The minimum role is defined in [RBAC and SoD](#rbac-and-sod).

| Command | Arguments and flags | Mutation | Result |
|---|---|---|---|
| `status` | `--country` | No | Last cycle, prefix counts and target state for each country |
| `health` | None | No | Liveness and readiness of the server |
| `run` | `--country`, `--target`, `--dry-run`, `--wait`, `--reason`, `--idempotency-key` | Yes | Identifier and state of a cycle |
| `watch` | `--country`, `--type` | No | Stream of events |
| `prefixes` | `--country`, `--family`, `--policy`, `--limit`, `--page-token` | No | Current prefixes of one country |
| `breaker list` | `--country`, `--target` | No | Circuit breaker keys and their last decisions |
| `breaker show` | `<KEY>` | No | Baseline, thresholds, last decision and candidate SHA-256 digest of one key |
| `breaker request-override` | `<KEY>`, `--candidate-sha256`, `--reason`, `--idempotency-key` | Yes | Identifier of an override request |
| `breaker approve-override` | `<REQUEST_ID>`, `--reason`, `--idempotency-key` | Yes | State of the override request |
| `targets list` | None | No | Configured targets |
| `targets show` | `<TARGET>` | No | Mode, last result and last commit time of one target |
| `audit` | `--since`, `--until`, `--actor`, `--action`, `--limit`, `--page-token` | No | Audit records, newest first |
| `keys list` | `--limit`, `--page-token` | No | Key identifiers, public keys, principals, roles and states, newest first |
| `keys request-add` | `--subject`, `--role`, `--auth-scheme`, `--public-key-file`, `--reason`, `--idempotency-key` | Yes | Identifier of a key request |
| `keys approve-add` | `<REQUEST_ID>`, `--reason`, `--idempotency-key` | Yes | State of the key request and the new key identifier |
| `keys revoke` | `<KEY_ID>`, `--reason`, `--idempotency-key` | Yes | Time of the revocation |

### Remote command flags

| Flag | Default | Constraint | Purpose |
|---|---|---|---|
| `--country` | `country` from the configuration | Two uppercase ASCII letters | Selects the country. `run` and `prefixes` require a value |
| `--target` | None | `frr`, `gobgp-feed`, `file`, `iosxe` or `ocserv` | Selects the target. `run` requires a value |
| `--dry-run` | `false` | Boolean | Calculates a cycle without a target change |
| `--wait` | `false` | Boolean | Waits until the cycle ends or `--timeout` expires |
| `--reason` | None | Required. 1 to 256 characters without control characters | Goes to the audit log |
| `--idempotency-key` | New random UUID | UUID | Identifies one mutation across retries |
| `--type` | All types | `cycle`, `breaker`, `target` or `key` | Filters events. The flag is repeatable |
| `--family` | `all` | `all`, `ipv4` or `ipv6` | Selects the address family |
| `--policy` | All policies | `201`, `202` or `203` | Selects the policy group |
| `--limit` | `100` | From `1` to `1000`. For `keys list`, from `1` to `500` | Limits one page |
| `--page-token` | None | Value from the previous page | Selects the next page |
| `--candidate-sha256` | None | Required. 64 lowercase hexadecimal characters | Binds the override to one candidate cover |
| `--since`, `--until` | None | RFC 3339 time | Limits the audit period |
| `--actor` | None | Principal name | Filters audit records by the principal that made the request |
| `--action` | None | Mutation command name, `bootstrap.import_keys` or `bootstrap.recover_keys` | Filters audit records by action |
| `--subject` | None | Required principal name | Names the owner of the new key |
| `--role` | None | Required role name | Sets the role of the new principal |
| `--auth-scheme` | `ed25519` | `ed25519` or `hkdf-hmac-sha256` | Selects the authentication scheme of the new key |
| `--public-key-file` | None | Regular file up to 4096 bytes of UTF-8 with one OpenSSH Ed25519 public key. Required for `ed25519`, forbidden for `hkdf-hmac-sha256` | Supplies the new key |

### Remote command rules

- `<KEY>` has the form `<COUNTRY>/<TARGET>/<INSTANCE>/<FAMILY>/<POLICY>`. The [circuit breaker contract](../circuit-breaker.md#state-key) defines the components.
- An override applies once to the candidate with the given digest. A different candidate needs a new request.
- An override must not bypass `corrupt_baseline`, `family_mismatch` or an empty target. The circuit breaker contract already defines this limit.
- An approved override does not set `--circuit-breaker-override`. The daemon still rejects that flag with a positive `--refresh-interval`.
- `watch` requires a `grpcs://` or `unix://` endpoint. With `https://`, it exits with code `2`.
- For `watch`, `--timeout` limits only the connection setup. The command then runs until the server closes the stream or the operator interrupts it.
- `keys request-add` never sends a secret. For `ed25519`, it sends the public key. For `hkdf-hmac-sha256`, it sends only the subject, the role, the scheme and the reason.
- `grctl` never creates an automation key. The [rotation procedure](control-plane-api.md#rotate-an-automation-key) supplies the secret on the host.
- `keys revoke` takes effect after one request. A delay would extend the life of a stolen key.

## Local commands

`manifest verify`, `diff`, `context`, `completion` and `version` never open a network connection. They work without a configured endpoint. `auth status` is also local. `auth whoami` and `auth test` contact the server.

| Command | Arguments and flags | Result |
|---|---|---|
| `manifest verify` | `--manifest`, `--artifact`, `--key-file`, `--domain` | Result of the signature check |
| `diff` | `--prev`, `--next`, `--max-drop-ratio` | Exact address set difference |
| `context list` | None | Context names and the active context |
| `context use` | `<NAME>` | Active context in the file |
| `context set` | `<NAME>` and the global connection flags | New or updated context |
| `context show` | `[NAME]` | One context without file contents |
| `context delete` | `<NAME>` | Removed context |
| `auth status` | None | Selected method, principal, key identifier, key fingerprint and key source |
| `auth whoami` | None | Principal and roles that the server reports |
| `auth test` | None | Result of one signed request without a mutation |
| `completion` | `bash`, `zsh` or `fish` | Completion script on stdout |
| `version` | None | Version, commit, Go version and platform |

### Local command flags

| Flag | Default | Constraint | Purpose |
|---|---|---|---|
| `--manifest` | None | Required regular file up to 4 KiB | Selects the manifest |
| `--artifact` | None | Required regular file. GoBGP 32 MiB, `ocserv` 1 MiB | Selects the signed artifact |
| `--key-file` | None | Required regular `0600` file up to 65 bytes, 64 hexadecimal characters and an optional LF | Supplies the manifest key |
| `--domain` | None | Required value from the next table | Selects the signature domain |
| `--prev`, `--next` | None | Required CIDR files up to 1 MiB each | Select the snapshots |
| `--max-drop-ratio` | None | Fraction `num/den`, at most `1/1` | Sets the largest permitted share of removed addresses |

| `--domain` | HKDF `info` | Artifact |
|---|---|---|
| `gobgp-v1` | `georoute-gobgp-manifest-v1` | GoBGP Schema v1 |
| `gobgp-v2-json` | `georoute-gobgp-manifest-v2-json` | GoBGP Schema v2 JSON |
| `gobgp-v2-ndjson` | `georoute-gobgp-manifest-v2-ndjson` | GoBGP Schema v2 NDJSON |
| `ocserv-v1` | `georoute-ocserv-manifest-v1` | `ocserv` profile |

### Local command rules

- `grctl` never detects the domain from the file content. The operator supplies it from trusted configuration.
- `context set` changes only the keys that the command line contains. It writes the file atomically with mode `0600` and does not keep comments.
- `context delete` rejects the active context with exit code `4`.
- `completion` ignores `--output` because its output is a shell script.

## Output modes

| Mode | Format | Stability |
|---|---|---|
| `table` | Aligned columns for people, without color | Can change in each release |
| `json` | One JSON document with a final LF | Stable. A minor release can add fields |
| `yaml` | One YAML document with the same fields as `json` | Same as `json` |

- Data goes to stdout. Errors and prompts go to stderr.
- `watch` writes one JSON object on each line in `json` mode. In `yaml` mode, it writes one document for each event.
- Address counts and other 64-bit or larger integers are decimal strings.
- Times use RFC 3339 in UTC.
- The YAML encoder must put each string value in double quotes. A country code therefore never becomes a boolean.
- `diff --output=json` writes the same RFC 8785 bytes as `georoute --diff-prev --diff-next` for two CIDR lists.

The same country in both machine formats:

```json
{"country":"NO","ipv4_prefixes":2,"ipv6_prefixes":1,"ready":true}
```

```yaml
country: "NO"
ipv4_prefixes: 2
ipv6_prefixes: 1
ready: true
```

If a command fails in `json` or `yaml` mode, stderr receives one JSON object:

```json
{"code":3,"message":"approval by the requester is not permitted","reason":"SOD_SAME_PRINCIPAL"}
```

## Configuration file

The default path is `~/.config/grctl/config.toml` on each platform.

```toml
version = 1
active_context = "lab"

[defaults]
country = "NO"
output = "table"
timeout = "30s"

[contexts.lab]
endpoint = "grpcs://192.0.2.10:8443"
audience = "exit-lab"
ca_file = "/home/operator/.config/grctl/lab-ca.pem"
auth = "operator"
principal = "alice"
key_id = "op-alice-2026"
identity_fingerprint = "SHA256:<BASE64>"
identity_file = "/home/operator/.ssh/id_ed25519"

[contexts.edge-v6]
endpoint = "https://[2001:db8::10]:8444"
audience = "exit-edge"
ca_file = "/etc/grctl/edge-ca.pem"
client_cert_file = "/etc/grctl/client.pem"
client_key_file = "/etc/grctl/client.key"
auth = "automation"
principal = "ci-render"
key_id = "ci-render-2026"
hmac_key_file = "/etc/grctl/control-hmac.key"
country = "UZ"

[contexts.local]
endpoint = "unix:///run/georoute/control.sock"
audience = "exit-local"
auth = "operator"
principal = "alice"
key_id = "op-alice-2026"
identity_fingerprint = "SHA256:<BASE64>"
```

### Configuration schema

| Key | Type | Place | Rule |
|---|---|---|---|
| `version` | Integer | Root | Required. Exactly `1` |
| `active_context` | String | Root | Name of an existing context |
| `country` | String | `[defaults]`, context | Exactly two uppercase ASCII letters |
| `output` | String | `[defaults]`, context | `table`, `json` or `yaml` |
| `timeout` | String | `[defaults]`, context | Go duration from `1s` to `1h` |
| `endpoint`, `audience`, `principal`, `key_id` | String | Context | Same rules as the global flags |
| `ca_file`, `client_cert_file`, `client_key_file` | String | Context | Absolute path |
| `auth` | String | Context | `operator` or `automation` |
| `identity_fingerprint`, `identity_file` | String | Context | Only with `auth = "operator"` |
| `hmac_key_file` | String | Context | Required with `auth = "automation"` |

- A context name must match `^[a-z0-9][a-z0-9_-]{0,63}$`.
- `grctl` rejects unknown keys, duplicate keys, incorrect types and a file larger than 64 KiB.
- `grctl` never expands variables or `~` inside the file.
- The file contains paths and fingerprints. It must not contain key material.

### File checks

`grctl` makes these checks on the open file descriptor before it parses the file:

1. Open the file with `O_NOFOLLOW`. A symlink is an error.
2. Confirm that the file is regular and has mode `0600`.
3. Confirm that the file owner is the effective user ID (EUID) of the process.
4. Read no more than the size limit plus one byte.

`ReadRegularBounded` in [fsio.go](../../../internal/fsio/fsio.go) already makes checks 1, 2 and 4. Issue #60 must add the owner check. The same rules apply to each private key file.

A missing default file is not an error for a local command. If `--config` or `GRCTL_CONFIG` names a missing file, `grctl` exits with code `2`.

On Windows, mode bits and the EUID do not exist. `grctl` must check the file owner and the access control list there. If it cannot check them, it must reject the file.

### File size limits

`grctl` must read each file through a bounded reader for regular files. The reader requests no more than the limit plus one byte. A larger file is an error with exit code `2` before any parsing.

| File | Limit | Mode `0600` and owner check |
|---|---:|---|
| `config.toml` | 64 KiB | Yes |
| CA bundle, `ca_file` | 256 KiB | No |
| Encrypted Ed25519 private key, `identity_file` | 64 KiB | Yes |
| Operator public key, `--public-key-file` | 4096 bytes of UTF-8 | No |
| mTLS client certificate, `client_cert_file` | 64 KiB | No |
| mTLS client private key, `client_key_file` | 64 KiB | Yes |
| Automation HMAC master key, `hmac_key_file` | 65 bytes | Yes |

- The limit of 65 bytes permits 64 hexadecimal characters and one LF. It equals `maxManifestKeyBytes` in [artifacts.go](../../../internal/app/artifacts.go).
- The limits for `manifest verify` and `diff` are in [Local command flags](#local-command-flags).
- Issue #60 must test each limit with a file of the exact size and with a file that is one byte larger.

### Country code protection

Some YAML 1.1 parsers read the unquoted value `NO` as the boolean `false`. This error is known as the Norway problem. `grctl` prevents it with four rules:

1. The configuration format is TOML. A bare word such as `NO` is not a valid TOML value.
2. The schema accepts only a string for `country`. It rejects `country = false` and does not convert the value.
3. The string must match `^[A-Z]{2}$`. `grctl` does not change lowercase letters.
4. The YAML output puts each string in double quotes.

| Input | Result |
|---|---|
| `country = "NO"` | Accepted as Norway |
| `country = NO` | Exit code `2`, TOML syntax error |
| `country = false` | Exit code `2`, type error for `country` |
| `country = "no"` | Exit code `2`, value error for `country` |

Issue #60 must test each row and the YAML output for `NO`.

## Value resolution

```mermaid
flowchart TD
    Flag{"Is the CLI flag set?"}
    Flag -->|"Yes"| Use["Use this value"]
    Flag -->|"No"| Env{"Is the GRCTL_* variable set and not empty?"}
    Env -->|"Yes"| Use
    Env -->|"No"| Context{"Does the active context contain the key?"}
    Context -->|"Yes"| Use
    Context -->|"No"| Defaults{"Does [defaults] contain the key?"}
    Defaults -->|"Yes"| Use
    Defaults -->|"No"| Builtin["Use the built-in default, if one exists"]
    Use --> Valid{"Is the complete configuration valid?"}
    Builtin --> Valid
    Valid -->|"Yes"| Run["Run the command"]
    Valid -->|"No"| Exit["Exit with code 2"]
```

The precedence is `CLI flags > GRCTL_* environment variables > active context > [defaults]`. `grctl` selects the active context first: `--context`, then `GRCTL_CONTEXT`, then `active_context`.

An invalid value in a higher source is an error. `grctl` never continues with a lower source.

## Security model

Issue #48 defines the server side of these rules. If the two contracts differ, neither side can ship until the maintainers correct the difference.

```mermaid
sequenceDiagram
    participant O as Operator
    participant C as grctl
    participant A as ssh-agent
    participant S as Control plane
    participant L as Audit log
    O->>C: grctl run --country=UZ --target=frr --reason "manual refresh"
    C->>S: TLS 1.3 handshake with the pinned CA
    C->>C: Build the canonical request with timestamp and nonce
    C->>A: Sign the request with the Ed25519 key
    A->>C: Signature
    C->>S: Request, signature and Idempotency-Key
    S->>S: Verify the time window and the signature
    S->>S: Register the key identifier and nonce atomically
    S->>S: Check RBAC and SoD
    alt Access denied
        S->>L: Record the denial
        S->>C: PermissionDenied or HTTP 403
        C->>O: Exit code 3
    else New Idempotency-Key
        S->>S: Bind the key to the digest, signed operation and wire protocol atomically
        S->>L: Record the mutation
        S->>C: Cycle identifier
        C->>O: Exit code 0
    else Completed Idempotency-Key with the same digest, signed operation and wire protocol
        S->>C: Stored response without a new cycle
        C->>O: Exit code of the stored response
    else Different digest, signed operation or wire protocol, or mutation in progress
        S->>C: FailedPrecondition or Aborted, HTTP 409
        C->>O: Exit code 4
    end
```

### Transport security

- The client must set `MinVersion` and `MaxVersion` to `tls.VersionTLS13`.
- The client must trust only the CA certificates from `--ca-file`. It must not use the system trust store.
- The client must check the server name or IP address against the certificate.
- `grctl` must not have a flag, variable or configuration key that disables verification.
- mTLS is optional for the client. A client certificate does not replace the request signature.
- `grctl` must not follow HTTP redirects.
- `grctl` must limit each response message to 32 MiB.

For a UDS endpoint, these rules apply:

- The socket mode must be `0660` or `0600`. `grctl` rejects a symlink and any wider mode.
- The server checks the peer credentials of each connection.
- Peer credentials do not replace the request signature, RBAC or SoD.

### Signed request

Both authentication methods sign the same canonical request. It is an RFC 8785 JSON object that contains only strings:

| Field | Content |
|---|---|
| `version` | `georoute-control-request-v1` |
| `audience` | Server name from the configuration |
| `principal` | Principal name |
| `key_id` | Key identifier, equal to `X-Georoute-Key-Id` |
| `auth_scheme` | `ed25519` or `hkdf-hmac-sha256`, equal to `X-Georoute-Auth-Scheme` |
| `operation` | HTTP method and request target. For gRPC, `POST` and the full method path |
| `body_sha256` | SHA-256 digest from the [body digest](#body-digest) rules, as 64 lowercase hexadecimal characters |
| `timestamp` | RFC 3339 time in UTC with seconds precision, equal to `X-Georoute-Timestamp` |
| `nonce` | 16 random bytes as 32 lowercase hexadecimal characters, equal to `X-Georoute-Nonce` |
| `idempotency_key` | UUID of the mutation, equal to `Idempotency-Key`. For other operations, an empty string |

An example with test values and an empty body:

```json
{"audience":"exit-lab","auth_scheme":"ed25519","body_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","idempotency_key":"","key_id":"op-alice-2026","nonce":"000102030405060708090a0b0c0d0e0f","operation":"GET /v1/status?country=UZ","principal":"alice","timestamp":"2026-12-28T12:00:00Z","version":"georoute-control-request-v1"}
```

The client does not send this object. The server must build the same object from its own data and the received request:

- The server takes `audience` from its own configuration.
- The server finds `principal` and the permitted scheme in the key registry through the key identifier.
- The server takes `operation` and `body_sha256` from the received request.
- A key works with one scheme only. The server must reject a scheme that differs from the registry.

### Request headers and metadata

HTTP requests use the header names. gRPC requests use the metadata keys, which are lowercase ASCII.

| HTTP header | gRPC metadata key | Value | Presence |
|---|---|---|---|
| `X-Georoute-Key-Id` | `x-georoute-key-id` | Key identifier, `^[a-z0-9][a-z0-9_-]{0,63}$` | Required |
| `X-Georoute-Auth-Scheme` | `x-georoute-auth-scheme` | `ed25519` or `hkdf-hmac-sha256` | Required |
| `X-Georoute-Timestamp` | `x-georoute-timestamp` | RFC 3339 UTC time with seconds precision and the suffix `Z` | Required |
| `X-Georoute-Nonce` | `x-georoute-nonce` | 16 random bytes as 32 lowercase hexadecimal characters | Required |
| `X-Georoute-Salt` | `x-georoute-salt` | 16 random bytes as 32 lowercase hexadecimal characters | Required for `hkdf-hmac-sha256`, forbidden for `ed25519` |
| `X-Georoute-Signature` | `x-georoute-signature` | Lowercase hexadecimal. 128 characters for Ed25519, 64 characters for HMAC-SHA-256 | Required |
| `Idempotency-Key` | `idempotency-key` | UUID as 36 lowercase characters with hyphens | Required for a mutation, forbidden for other operations |

The server must check the headers and metadata before it verifies the signature:

| Violation | HTTP status | gRPC status | Exit code |
|---|---:|---|---:|
| An `X-Georoute-*` name appears more than once | `401` | `Unauthenticated` | `3` |
| An `X-Georoute-*` value is missing, forbidden or malformed | `401` | `Unauthenticated` | `3` |
| `Idempotency-Key` appears more than once | `400` | `InvalidArgument` | `2` |
| `Idempotency-Key` is missing, forbidden or malformed | `400` | `InvalidArgument` | `2` |

- HTTP header names are not case-sensitive. The server must count two names that differ only in case as duplicates.
- The server must not select the first or last value of a duplicate. It must not join the values.
- The server must not trim or change a value before the check.

### Body digest

| Transport | Input of SHA-256 |
|---|---|
| HTTP/REST | Exact raw bytes of the HTTP request body |
| gRPC, including UDS | Exact bytes of the one serialized Protobuf request message, without the gRPC frame header and before compression |

- An empty body has the digest `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- The gRPC client must serialize the message once with `proto.MarshalOptions{Deterministic: true}`. It must hash and send the same bytes.
- The gRPC server must hash the received message bytes after decompression and before unmarshaling. It must not serialize the message again, because another library version can write different bytes.
- An HTTP client must not send `Content-Encoding`. The server must reject a request that contains it with `400`.
- The server must limit the body size before it calculates the digest. Issue #48 defines this limit.

### Operator authentication

1. `grctl` asks `ssh-agent` for the key with the configured fingerprint. It uses `golang.org/x/crypto/ssh/agent` and `SSH_AUTH_SOCK`.
2. If the agent is not available or does not contain the key, `grctl` uses `--identity-file`.
3. If neither source supplies the key, `grctl` exits with code `3`.

- The key must be Ed25519. `grctl` rejects each other key type.
- The key signs the `SSHSIG` signed data from the OpenSSH file `PROTOCOL.sshsig`. The namespace is `georoute-control-v1`, the reserved field is empty and the hash algorithm is `sha512`. The message is the canonical request.
- An SSH login signature is therefore not valid for the API.
- `X-Georoute-Signature` contains only the raw Ed25519 signature of 64 bytes. It does not contain the `SSHSIG` envelope or PEM armor.
- If the agent refuses to sign, `grctl` stops with code `3` and does not use the key file.
- The key file must be encrypted and pass the [file checks](#file-checks). Its fingerprint must equal the configured fingerprint.
- `grctl` reads the passphrase only from a terminal and without echo. Without a terminal, it exits with code `3`.

An untrusted key file can request an expensive KDF and exhaust the local host. `grctl` must read the KDF name and cost from the file header before it derives a key:

| KDF | Maximum cost |
|---|---|
| OpenSSH `bcrypt` | 1024 rounds |
| Argon2id | 256 MiB of memory and 16 iterations |
| scrypt | 256 MiB of memory |

- The first version accepts only the OpenSSH private key format with the `bcrypt` KDF. It must reject each other KDF.
- The Argon2id and scrypt limits apply if a later version adds a key format that uses them.
- A cost above the limit, an unknown KDF or a malformed header gives exit code `2`. `grctl` must not ask for the passphrase in these cases.

### Automation authentication

| Parameter | Value |
|---|---|
| Master key | 32 random bytes, stored as 64 hexadecimal characters |
| Salt | 16 new random bytes for each request |
| HKDF-SHA-256 `info` | `georoute-control-request-v1` |
| Derived key | 32 bytes |
| HMAC-SHA-256 input | Bytes of the canonical request |

- HKDF is the KDF from RFC 5869.
- The control key must differ from the manifest key. The `info` value also separates the two domains.
- `grctl` sends the salt in `X-Georoute-Salt`. The server compares the HMAC in constant time.
- The salt is not a field of the canonical request. A changed salt gives a different derived key, so the HMAC check fails.

### Secret handling

These rules apply to both authentication methods:

- `grctl` must overwrite each secret with `clear(...)` after use. It must register `defer clear(...)` immediately after it receives the buffer, so error paths also clear it.
- For the operator method, the rule covers private key file contents, decrypted private keys and passphrases.
- For the automation method, the rule covers raw and decoded HMAC master keys and derived HMAC keys.
- `grctl` must hold a secret in a byte slice. It must not convert a secret to a string.
- Each type that contains a secret must have `String()` and `GoString()` methods that return `[redacted]`. `Key` in [manifest.go](../../../internal/manifest/manifest.go) already uses this text.
- A test must format each such type with `%v`, `%+v`, `%#v` and `%s`. The output must not contain secret bytes.
- `clear(...)` does not reach copies inside the Go runtime or a library. This limit is a residual risk.

### Replay protection

Replay protection and [mutation idempotency](#mutation-idempotency) are separate mechanisms. Replay protection permits each signature once, as RFC 9421, section 7.2.2, recommends for a nonce. It applies to each request, including a read.

- The server must reject a timestamp more than 60 seconds from its own clock.
- After the signature check, the server must check and register the pair `(key_id, nonce)` in one atomic operation. It must complete the registration before it calls a handler.
- If two requests with the same pair arrive together, the server must accept exactly one.
- A registered pair is an authentication error, `401` or `Unauthenticated`. `grctl` exits with code `3`.
- The server must keep each pair for at least 120 seconds, also across a restart of the daemon.
- If the nonce store is full or not available, the server must reject the request.
- The server must not register a nonce from a request with an incorrect signature. Such a request could otherwise fill the store.

### Mutation idempotency

Each mutation must have an `Idempotency-Key`. The key prevents a second execution when a client repeats a request after an unknown result.

- The uniqueness scope is `(principal_id, audience, operation, idempotency_key)`. `principal_id` is the principal name, not the key identifier.
- In this scope, `operation` is the full Protobuf method name. It is the same for gRPC and HTTP/REST.
- At first receipt, the server must create the record in one atomic operation. The record binds `body_sha256`, the signed `operation` field and `wire_protocol` to the key.
- A different request target is a conflict, even with an equal body.
- `wire_protocol` is `http-json` for HTTP/REST and `grpc-protobuf` for gRPC. The server must set it from the interface that received the request. The value `local` occurs only in [audit records of host commands](control-plane-api.md#audit-records).
- gRPC over TLS and gRPC over UDS share `wire_protocol = "grpc-protobuf"`.
- In the next table, "same request" means equal `body_sha256`, signed `operation` and `wire_protocol`. Any difference makes a "different request".
- The server must check authentication, the nonce, RBAC and SoD on each request before it reads the record.

| State of the `Idempotency-Key` | Server action | HTTP status | gRPC status | Exit code |
|---|---|---|---|---|
| New | Binds the digest, signed `operation` and `wire_protocol`, and executes the mutation | Status of the result | Status of the result | Code of the result |
| Complete, same request | Returns the stored response and does not execute the mutation | Stored status | Stored status | Code of the stored result |
| In progress, same request | Rejects with the reason `IDEMPOTENCY_IN_PROGRESS` | `409` | `Aborted` | `4` |
| Complete or in progress, different request | Rejects with the reason `IDEMPOTENCY_KEY_REUSED` | `409` | `FailedPrecondition` | `4` |

- A retry must use the same `Idempotency-Key`, signed `operation`, `wire_protocol` and body bytes. It must have a new timestamp, a new nonce and a new signature.
- A gRPC retry can use TLS or UDS, regardless of the first connection. If the record is complete and the request is the same, the server returns the stored result.
- A retry with the same `Idempotency-Key` and a different `wire_protocol` is a conflict. The server rejects it with `IDEMPOTENCY_KEY_REUSED`, `409` or `FailedPrecondition`, and does not execute it.
- A client can retry after `IDEMPOTENCY_IN_PROGRESS` with a growing delay. It must not retry after `IDEMPOTENCY_KEY_REUSED`.
- A mutation leaves the state "in progress" only when it commits or fails terminally. The server must store both results.
- The server must keep a complete record for at least 24 hours after completion. It must not delete a record in progress.
- The records must survive a restart of the daemon. The server must commit the result of a mutation and its record consistently.
- After a restart, the server must find the result of each mutation in progress. It must not execute the mutation again. If it cannot find the result, it must store the terminal failure `OUTCOME_UNKNOWN`.
- `OUTCOME_UNKNOWN` has the status `500` or `Internal`, and `grctl` exits with code `1`. The operator must read the server state before a new mutation.
- Each daemon instance must have one state store with one writer. gRPC, HTTP/REST and UDS must share this store. Issue #48 defines it.
- If the store is full or not available, the server must reject the mutation before execution.
- `grctl` never retries a mutation automatically. After an unknown result, stderr shows the `Idempotency-Key` for a manual retry.

### Authentication tests

Issue #54 owns the known-answer tests of the authentication. Issues #49, #55 and #61 own the tests of their transports and of the client. Together, these tests cover the requirements `CRYPTO-030..032`. A test that only signs and verifies with the same code is not sufficient.

| Test group | Required content |
|---|---|
| Cross-oracle | Known answer tests (KATs) for the canonical request, body digest, `SSHSIG` signature, HKDF and HMAC. An independent implementation must produce the expected values |
| Negative | Rejection of a changed field, body, salt or signature, a repeated nonce, an old timestamp, a scheme of the other method and each duplicate header or metadata key |
| All transports | The same positive and negative cases on gRPC, HTTP/REST and UDS, with concurrent duplicates and a daemon restart |

- The concurrent test must send one signed request many times in parallel. The server must accept exactly one.
- The idempotency test must send requests with one `Idempotency-Key` and different nonces in parallel. The server must execute exactly one mutation.
- The wire protocol test must repeat a complete mutation with the same `Idempotency-Key` and a new nonce, in both directions of each pair:
  - Positive: gRPC over TLS and gRPC over UDS have the same `wire_protocol`. The server must return the stored result.
  - Negative: HTTP/REST and gRPC have a different `wire_protocol`. The server must return `IDEMPOTENCY_KEY_REUSED` and must not execute the mutation.

### RBAC and SoD

| Role | Permitted commands |
|---|---|
| `viewer` | `status`, `health`, `watch`, `prefixes`, `breaker list`, `breaker show`, `targets`, `auth whoami`, `auth test` |
| `operator` | All `viewer` commands, `run`, `breaker request-override` |
| `approver` | All `viewer` commands, `breaker approve-override` |
| `auditor` | All `viewer` commands, `audit`, `keys list` |
| `key-admin` | All `viewer` commands, `keys` |

- The server must deny each operation that this table does not permit.
- The requester of an override must not approve the same request. The same rule applies to `keys request-add`.
- The server compares principals, not keys. Two keys of one principal do not satisfy SoD.
- A request expires 15 minutes after its creation. An approval works once.
- An automation principal must not have the role `approver` or `key-admin`.
- [ADR-0007](../adr/0007-control-plane-api-contract.md#8-provision-the-first-keys-on-the-host) defines how the server receives its first two `key-admin` keys. It also defines the recovery of lost keys. `grctl` has no command for these steps.
- HTTP/REST, gRPC and UDS must call the same authorization function. A test must compare the result of each unary operation on each transport. For `watch`, it must compare gRPC over TLS and over UDS.
- The server must record each mutation and each denial in the audit log.

### Output safety

- `grctl` must not print a private key, passphrase, HMAC key, derived key or complete signature. This rule includes errors and debug text.
- `grctl` treats each string from a server or file as untrusted.
- In `table` mode and in stderr text, `grctl` must replace control characters with visible `\xNN` or `\uNNNN` escapes. This set contains C0, DEL, C1 and the bidirectional controls.
- In `json` and `yaml` modes, `grctl` must write the same characters as string escapes.
- `grctl` must reject invalid UTF-8 from the server.

## Exit codes

| Code | Meaning | Operator action |
|---:|---|---|
| `0` | Success | None |
| `1` | Runtime, transport, server or signature check failure | Read stderr and correct the cause |
| `2` | Invalid CLI usage, configuration or input value | Correct the command or the configuration |
| `3` | Authentication, authorization, RBAC or SoD denial | Check the identity, the role and the second principal |
| `4` | Resource not found, conflict, circuit breaker block or failed precondition | Read the current state before a new attempt |
| `5` | Interruption, timeout or exceeded deadline | Check the server state before a retry |

The server status selects the code:

| gRPC status | HTTP status | Exit code |
|---|---|---:|
| `OK` | `2xx` | `0` |
| `InvalidArgument`, `OutOfRange` | `400`, `422` | `2` |
| `Unauthenticated` | `401` | `3` |
| `PermissionDenied` | `403` | `3` |
| `NotFound` | `404` | `4` |
| `AlreadyExists`, `Aborted` | `409` | `4` |
| `FailedPrecondition` with the reason `IDEMPOTENCY_KEY_REUSED` | `409` | `4` |
| `FailedPrecondition` with another reason, including a circuit breaker block | `412` | `4` |
| `DeadlineExceeded`, `Canceled` | `408`, `504` | `5` |
| Each other status | Each other status | `1` |

Local results use the same codes:

| Event | Exit code |
|---|---:|
| Incorrect manifest signature | `1` |
| TLS or certificate verification failure | `1` |
| Unsafe or too large configuration, certificate or key file | `2` |
| KDF cost above the limit or unknown KDF | `2` |
| Missing key, incorrect passphrase or agent refusal | `3` |
| Drop ratio above `--max-drop-ratio` | `4` |
| `SIGINT` or `SIGTERM` | `5` |

- With `--wait`, `run` returns the result of the cycle. A circuit breaker block gives code `4`.
- Without `--wait`, code `0` means only that the server accepted the cycle.
- After code `5`, a mutation can still complete on the server.

## Backward compatibility

`georoute` keeps each existing flag, output and exit code. Issues #60 and #61 must not change them. Existing scripts need no change.

| `georoute` operation | `grctl` command | Coverage in `grctl` |
|---|---|---|
| `--verify-manifest` and `--verify-feed`, GoBGP Schema v1 | `manifest verify --domain=gobgp-v1` | Complete |
| The same flags, GoBGP Schema v2 | `manifest verify --domain=gobgp-v2-json` or `gobgp-v2-ndjson` | Signature and encoding. No check of covers, counts, digests or country |
| The same flags, `--target=ocserv` | `manifest verify --domain=ocserv-v1` | Signature and encoding. No comparison with the expected country or group |
| `--diff-prev` and `--diff-next`, CIDR lists | `diff` | Complete, with the same JSON bytes |
| The same flags, GoBGP Schema v2 feeds | None | Not available. `grctl` rejects the input with code `2` |
| `--max-drop-ratio` | `diff --max-drop-ratio` | Complete, with a different exit code |
| `GEOROUTE_MANIFEST_KEY_HEX` | None | Not available. `grctl` requires `--key-file` |

Both binaries use [internal/manifest](../../../internal/manifest/manifest.go) and [internal/cover](../../../internal/cover/diff.go). The complete Schema v2 and `ocserv` checks are in packages that `grctl` must not import. Use `georoute` before you import such an artifact.

After a successful `gobgp-v2-*` or `ocserv-v1` check, `grctl` must state on stderr that it did not check the content.

| Event | `georoute` | `grctl` |
|---|---:|---:|
| Success | `0` | `0` |
| Incorrect signature | `1` | `1` |
| Drop ratio above the limit | `1` | `4` |
| Invalid drop ratio or missing snapshot flag | `1` | `2` |
| Invalid startup configuration | `2` | `2` |

## Binary size measurement

This procedure proves that `grctl` adds no code to the daemon. Issue #60 must put the results in its merge request.

- Run all commands in the same [development container](../../../Containerfile.dev) image. Its base is `golang:1.27.5-trixie`, pinned by digest.
- The image sets `CGO_ENABLED=1`. Pass `CGO_ENABLED=0`, `GOOS` and `GOARCH` to each `go build` and each `go list -deps`. Without them, `go list` can show the dependencies of a different build.
- Both architectures, `linux/amd64` and `linux/arm64`, need the size check and the dependency check.

1. Check out the base commit, which does not contain `cmd/grctl`. Build the daemon for both architectures:

   ```bash
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags '-s -w -X main.version=size-check' -o build/size/georoute-before-amd64 ./cmd/georoute
   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags '-s -w -X main.version=size-check' -o build/size/georoute-before-arm64 ./cmd/georoute
   ```

2. Check out the change, which contains `cmd/grctl`. Build the daemon again:

   ```bash
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags '-s -w -X main.version=size-check' -o build/size/georoute-after-amd64 ./cmd/georoute
   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags '-s -w -X main.version=size-check' -o build/size/georoute-after-arm64 ./cmd/georoute
   ```

3. Read the sizes in bytes:

   ```bash
   stat -c '%n %s' build/size/georoute-before-amd64 build/size/georoute-after-amd64
   stat -c '%n %s' build/size/georoute-before-arm64 build/size/georoute-after-arm64
   ```

4. Read the module versions in each binary:

   ```bash
   go version -m build/size/georoute-before-amd64 build/size/georoute-after-amd64
   go version -m build/size/georoute-before-arm64 build/size/georoute-after-arm64
   ```

5. List the daemon dependencies after the change:

   ```bash
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go list -deps ./cmd/georoute
   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go list -deps ./cmd/georoute
   ```

6. List the CLI dependencies:

   ```bash
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go list -deps ./cmd/grctl
   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go list -deps ./cmd/grctl
   ```

Each acceptance rule applies to each architecture separately:

| Check | Acceptance rule |
|---|---|
| Size delta, equal module versions | Exactly 0 bytes |
| Size delta, changed shared module version | The merge request names the module and the delta |
| Step 5 | No `cobra`, `pflag`, `go-toml`, `go.yaml.in/yaml`, `golang.org/x/term` or `internal/grctl` package |
| Step 6 | No package from the [forbidden list](../adr/0006-grctl-operator-cli-architecture.md#2-keep-the-adr-0003-package-boundaries) |

- The new CLI modules can raise the version of a shared module, for example `golang.org/x/sys`. Step 4 shows this change.
- Keep the change that adds the control plane server separate. Issues #49 and #55 measure the size delta of the server. Issue #55 also measures the gRPC dependency.
- `cmd/repoquality` must make the checks of steps 5 and 6 automatically in CI, for both architectures and with the same environment.

## Examples

These commands show the contract. They work after issues #49, #54, #55, #60 and #61 are complete.

### Configure and check a context

1. Create the context:

   ```bash
   grctl context set lab \
     --endpoint=grpcs://192.0.2.10:8443 \
     --audience=exit-lab \
     --ca-file="$HOME/.config/grctl/lab-ca.pem" \
     --principal=alice \
     --key-id=op-alice-2026 \
     --identity-fingerprint='SHA256:<BASE64>'
   ```

2. Select the context:

   ```bash
   grctl context use lab
   ```

3. Check the identity and the signature:

   ```bash
   grctl auth test
   ```

   Expected result: exit code `0`.

### Inspect contexts and the identity

```bash
grctl context list
```

```bash
grctl context show lab
```

```bash
grctl context delete edge-v6
```

```bash
grctl auth status
```

```bash
grctl auth whoami
```

### Read the state

```bash
grctl status --country=UZ --output=json
```

```bash
grctl health
```

```bash
grctl prefixes --country=UZ --family=ipv4 --limit=2
```

Example output of the last command:

```text
PREFIX           FAMILY  POLICY
192.0.2.0/24     ipv4    201
198.51.100.0/24  ipv4    202
```

```bash
grctl targets list
```

```bash
grctl targets show frr
```

```bash
grctl breaker list --country=UZ
```

```bash
grctl breaker show UZ/frr/default/ipv4/aggregate
```

```bash
grctl watch --country=UZ --type=cycle --type=breaker --output=json
```

```bash
grctl audit --since=2026-12-28T00:00:00Z --actor=alice --limit=20
```

### Start a cycle

```bash
grctl run --country=UZ --target=frr --dry-run --wait --timeout=5m --reason='Check the new source'
```

Expected result: exit code `0` and no route change.

### Approve a circuit breaker override

Set `SHA256` to the candidate digest from `grctl breaker show`. Set `REQUEST_ID` to the identifier that step 1 prints.

1. The first principal has the role `operator` and creates the request:

   ```bash
   grctl breaker request-override UZ/frr/default/ipv4/aggregate \
     --candidate-sha256="$SHA256" \
     --reason='The registry confirmed the withdrawal'
   ```

2. The second principal has the role `approver` and approves the request:

   ```bash
   grctl --context=lab-approver breaker approve-override "$REQUEST_ID" \
     --reason='Checked against the registry'
   ```

   Expected result: exit code `0`. If the first principal tries this step, the exit code is `3`.

### Add and revoke a key

Set `REQUEST_ID` to the identifier that `keys request-add` prints. Set `KEY_ID` to a key identifier from `keys list`.

```bash
grctl keys list
```

```bash
grctl keys request-add --subject=bob --role=viewer --public-key-file=bob.pub --reason='New operator'
```

```bash
grctl --context=lab-key-admin keys approve-add "$REQUEST_ID" --reason='Identity confirmed'
```

```bash
grctl keys revoke "$KEY_ID" --reason='Lost device'
```

The approver of a key needs the role `key-admin` and must not be the requester.

### Verify a manifest offline

```bash
grctl manifest verify \
  --domain=gobgp-v1 \
  --manifest=/var/lib/georoute/uz-feed.manifest \
  --artifact=/var/lib/georoute/uz-feed.json \
  --key-file=/etc/georoute/manifest.key
```

Expected result: exit code `0`. The key file owner must be the user who runs the command.

### Compare two snapshots offline

`prev.txt` contains two prefixes:

```text
192.0.2.0/24
198.51.100.0/24
```

`next.txt` contains three prefixes:

```text
192.0.2.0/24
198.51.100.0/25
203.0.113.0/25
```

```bash
grctl diff --prev=prev.txt --next=next.txt --max-drop-ratio=1/10 --output=json
```

```json
{"added":["203.0.113.0/25"],"added_addr_count":"128","drop_ratio":"1/4","next_addr_count":"512","prev_addr_count":"512","removed":["198.51.100.128/25"],"removed_addr_count":"128","unchanged_count":"384"}
```

Expected result: exit code `4`, because `1/4` is greater than `1/10`.

### Install completion and show the version

```bash
grctl completion bash > ~/.local/share/bash-completion/completions/grctl
```

```bash
grctl version --output=json
```

## Related documents

- [ADR-0006: Build the operator CLI grctl as a separate binary over one Protobuf contract](../adr/0006-grctl-operator-cli-architecture.md)
- [ADR-0003: Adopt four-tier vertical-slice package architecture](../adr/0003-adopt-vertical-slice-package-architecture.md)
- [Signed GoBGP and ocserv manifests and CIDR set diffing](../manifest-and-diff.md)
- [Circuit breaker contract](../circuit-breaker.md)
- [Security threat model](../security/threat-model.md)
- [Configuration and CLI reference](../configuration.md)
- [Glossary](../glossary.md)
