---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# `<Interface>` reference

This reference is for `<audience, for example operators who configure georoute>`. It lists every `<flag, field, endpoint or code>` of `<interface>`. Use it to find an exact name, default and constraint.

> Guidance: Replace each value in angle brackets. The rows below are examples from the `georoute` CLI. Replace them with the complete interface and delete all guidance blocks.

## Value resolution

> Guidance: Show the order in which the program selects a value. Delete the diagram content that does not apply, but keep one diagram.

```mermaid
flowchart TD
    Flag{"Is the CLI flag set?"}
    Flag -->|"Yes"| UseFlag["Use the flag value"]
    Flag -->|"No"| Env{"Is the environment variable set and not empty?"}
    Env -->|"Yes"| UseEnv["Use the variable value"]
    Env -->|"No"| UseDefault["Use the default value"]
    UseFlag --> Valid{"Is the value valid?"}
    UseEnv --> Valid
    UseDefault --> Valid
    Valid -->|"Yes"| Run["Start the cycle"]
    Valid -->|"No"| Exit["Exit with code 2"]
```

> Guidance: State each exception to the order. The empty-value rule has exceptions for the circuit breaker variables.

## Parameters

> Guidance: List all parameters. Copy each default from the source code. State units, ranges and forbidden combinations.

| Flag | Environment variable | Default | Constraint | Purpose |
|---|---|---|---|---|
| `--country` | `GEOROUTE_COUNTRY` | `RU` | Two ASCII letters | Selects the country |
| `--refresh-interval` | `GEOROUTE_REFRESH_INTERVAL` | `0` | Duration | Sets the daemon interval. `0` runs one cycle. |
| `--log-format` | `GEOROUTE_LOG_FORMAT` | `text` | `text` or `json` | Selects the log encoding |

## Metrics

> Guidance: Give the type and all labels of each metric. Delete this section if the interface has no metrics.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `georoute_runs_total` | Counter | `country`, `result` | Completed cycles |
| `georoute_last_success_unixtime` | Gauge | `country` | Time of the last successful cycle |

## Exit codes

| Code | Meaning | Operator action |
|---:|---|---|
| `0` | Success | None |
| `1` | Runtime, artifact or policy failure | Read the log and correct the cause |
| `2` | Invalid flag, variable or combination | Correct the configuration |

## Examples

> Guidance: Give one minimal example and one example for a common variant. Each command must run as written.

The CLI flag overrides the environment variable. This command checks the country `UZ`:

```bash
sudo env GEOROUTE_COUNTRY=RU georoute --country=UZ --dry-run
```

This command writes structured logs:

```bash
sudo georoute --country=UZ --log-format=json --dry-run
```

Expected result: each command exits with code `0` and changes no route.

## Related documents

> Guidance: Link to the guide that uses this interface. Do not repeat its steps here.

- [Configuration and CLI reference](../configuration.md)
- [Glossary](../glossary.md)
