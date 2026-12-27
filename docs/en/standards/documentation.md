---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "reference"
template: "../templates/reference.md"
---

# Documentation standard

This contract is for contributors and reviewers of `georoute` documentation. It defines the required metadata, structure, prose and diagrams of every document under `docs/en/` and `docs/ru/`. After reading it, you can write a document pair that passes the repository gate and the review.

## Workflow

```mermaid
flowchart TD
    Need["A behavior, flag or procedure changes"] --> Choose["Choose a template by document type"]
    Choose --> English["Write the English document"]
    English --> Russian["Write the Russian counterpart"]
    Russian --> Track["Add both files to the Git index"]
    Track --> Gate{"Does cmd/repoquality pass?"}
    Gate -->|"No"| Fix["Fix each diagnostic"]
    Fix --> Gate
    Gate -->|"Yes"| Review{"Does the review pass?"}
    Review -->|"No"| Fix
    Review -->|"Yes"| Merge["Merge with the code change"]
```

## Machine checks and review checks

`cmd/repoquality` checks only a part of this contract. The reviewer checks the other rules.

| Rule | Checked by |
|---|---|
| Every English document has a Russian counterpart at the same relative path | `bilingual-doc-parity` |
| Every opening code fence has a language tag | `no-untagged-code-fence` |
| Every local link and image path resolves to an existing file | `no-broken-doc-link` |
| No private hostname, legacy identity or other listed private value appears | `no-private-leak` |
| No attribution trailer or generator notice appears | Attribution rules of `cmd/repoquality` |
| Front matter, opening paragraph, prose, examples, Mermaid and SVG rules hold | Review |
| Accepted ADRs stay unchanged | Review |
| The review date is within the allowed interval | Review |

## Front matter

Every active document starts with this YAML block. Keep all five fields.

```yaml
---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "../templates/howto.md"
---
```

| Field | Value |
|---|---|
| `owner` | GitHub login of the person who answers for the content |
| `last_reviewed` | Date of the last full content review, in `YYYY-MM-DD` format |
| `status` | `active`, or a lifecycle status from the table below for an ADR or RFC |
| `doc_type` | One of `architecture`, `howto`, `reference`, `runbook`, `adr`, `rfc`, `index`, `template` |
| `template` | Relative path from the document to its template |

Rules for special cases:

- A document directly under `docs/en/` or `docs/ru/` uses the path `templates/<name>.md`.
- An index page has `doc_type: "index"` and points to the template catalog, `README.md`.
- The template catalog has `doc_type: "template"` and points to itself.
- Each template file carries the front matter of the document that you create from it.
- A standard has `doc_type: "reference"`.
- An ADR also has a `date` field with the decision date.

| Document | Allowed `status` values |
|---|---|
| ADR | `proposed`, `accepted`, `rejected`, `superseded`, `deprecated` |
| RFC | `draft`, `review`, `accepted`, `rejected`, `withdrawn` |
| Other documents | `active` |

## Root README files

`README.md` and `README.ru.md` in the repository root are project landing pages. These rules replace the front matter and diagram rules for them:

- Do not add YAML front matter.
- Show the visual overview as an SVG diagram, a Mermaid diagram or both.
- Keep the structure and the content of both files equal.
- Follow the other rules for prose, code examples, links and SVG files.

## Opening paragraph

The first paragraph follows the title. It states three facts:

1. The target audience.
2. The single purpose of the document.
3. The result that the reader can achieve afterwards.

Move content with another purpose to its own document. Keep one canonical document for each topic.

## Prose rules

| Text | English limit | Russian limit |
|---|---|---|
| Instruction sentence | 20 words | 20 words |
| Descriptive sentence | 25 words | 20 words |
| Paragraph | 6 sentences, one topic | 6 sentences, one topic |

- Use the active voice and name the actor.
- Use the present tense for facts and the imperative for steps.
- Use one term for one concept. Take the term from the [glossary](../glossary.md).
- Define an abbreviation at its first use.
- Put a condition before its instruction and a warning before its step.
- Write one action in each numbered step. Put the expected result after the step.
- Delete filler, evaluations and courtesy words.
- Keep `must`, `can`, `may` and each negation exact in both languages.
- Keep identifiers, code, paths and quoted output unchanged in the translation.

| Do not write | Write |
|---|---|
| `It should be noted that the lock is acquired.` | `GeoRoute acquires the lock.` |
| `Perform a restart of the service.` | `Restart the service.` |
| `The feed is simply rejected if it is empty.` | `GeoRoute rejects an empty feed.` |

## Code examples

Every active document contains at least one concrete example that the reader can run or verify.

| Tag | Content |
|---|---|
| `sh` | Command blocks in runbooks and in the runbook template, per `dev-runbook` |
| `bash` | Command blocks in how-to, reference, architecture and other documents |
| `text` | Command output, log lines and file names |
| `yaml`, `json`, `go` | Configuration, data and source code |
| `markdown` | Markdown source |
| `mermaid` | Diagrams |

- Put a command and its output in separate blocks.
- In a runbook cheat-sheet, put a separate `# <comment>` line immediately above every command.
- Use a placeholder in angle brackets only for a value that varies, for example `<DIGEST>`.
- Use a four-backtick outer fence for nested Markdown. Tag the inner fences too.
- For routable example addresses and autonomous system numbers (ASNs), use only the values from this table.

| Resource | Allowed values | Source |
|---|---|---|
| IPv4 | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | RFC 5737 |
| IPv6 | `2001:db8::/32` | RFC 3849 |
| ASN | `64496..64511`, `65536..65551` | RFC 5398 |

Two groups of addresses are outside this rule. Use them only where the technical content requires them:

- Loopback addresses `127.0.0.1` and `::1`, for example in a local listen address.
- Default routes `0.0.0.0/0` and `::/0` in negative examples, for example in a rejected feed.

This example shows a nested Markdown block:

````markdown
Check the FRR configuration:

```bash
sudo vtysh -C -f /etc/frr/frr.conf
```
````

## Mermaid diagrams

Every active document contains at least one valid Mermaid diagram. One diagram explains one concept. ASCII art is forbidden.

| Subject | Diagram |
|---|---|
| Decision, control flow or topology | `flowchart` |
| Exchange between components over time | `sequenceDiagram` |
| Lifecycle of one entity | `stateDiagram-v2` |
| Data model and relations | `erDiagram` |

Use a table when the content is a list of options. Translate the labels in the Russian document. Keep identifiers unchanged.

## SVG diagrams

Add an SVG diagram for a multi-layer topology, pipeline, supply chain or trust boundary. The SVG supplements the Mermaid diagram and does not replace it.

- Store the file as `docs/assets/<kebab-slug>.svg`.
- Write valid XML with an explicit `viewBox`, a `<title>` and a `<desc>`.
- Do not use `<script>`, `<image>`, external fonts or external references. The `xmlns` namespace identifier is the only permitted URL.
- Use high-contrast colors and a light canvas. Do not encode a meaning with color alone.
- Use only the example values from the table above.
- Render the file after each edit. Check that no text overlaps or leaves its card.
- Use one file in both languages. Describe its content in the text of each document.

| Diagram | Subject |
|---|---|
| [Control plane and data plane](../../assets/architecture-control-data-plane.svg) | FRR transaction, targets, policy routing and package tiers |
| [Streaming merge pipeline](../../assets/streaming-merge-pipeline.svg) | Two passes, sorted runs, oracle and dispatch |
| [Release supply chain](../../assets/release-supply-chain.svg) | Commit, artifacts, provenance, signatures and mirror parity |
| [Threat model boundaries](../../assets/threat-model-boundaries.svg) | Four trust zones and their controls |

Embed a diagram with descriptive alternative text:

```markdown
![Control plane and data plane of georoute](../../assets/architecture-control-data-plane.svg)
```

## Template registry

Start every new document from a template. The [template catalog](../templates/README.md) explains the choice.

| `doc_type` | Template | Use |
|---|---|---|
| `architecture` | [architecture.md](../templates/architecture.md) | Explain a design, its boundaries and its invariants |
| `howto` | [howto.md](../templates/howto.md) | Guide the reader through one task |
| `reference` | [reference.md](../templates/reference.md) | List exact flags, fields, metrics or codes |
| `runbook` | [runbook.md](../templates/runbook.md) | Operate or recover a live environment |
| `adr` | [adr.md](../templates/adr.md) | Record a decision |
| `rfc` | [rfc.md](../templates/rfc.md) | Propose a design for review |
| `index`, `template` | [README.md](../templates/README.md) | Navigate to other documents |

## ADR immutability

The files `0001-*.md`, `0002-*.md` and `0003-*.md` under `docs/en/adr/` and `docs/ru/adr/` are frozen. Do not add new front matter fields, diagrams or corrections to them.

The body of every accepted ADR is frozen. To change a decision, allocate the next number in the [ADR registry](../adr/README.md) and write a new ADR.

- For a later ADR, change only its status to `superseded` and add one `superseded-by: ADR-NNNN` line.
- For `0001`, `0002` and `0003`, record `superseded-by: ADR-NNNN` only in the registry.

## Freshness

| `doc_type` | Maximum age of `last_reviewed` |
|---|---|
| `howto`, `reference`, `runbook` | 180 days |
| `architecture`, `index`, `template` | No fixed limit. Review with each related change. |
| `adr`, `rfc` | No limit after the final status |

1. Compare the document with the current code and commands.
2. Correct both language versions.
3. Update `last_reviewed` in both files.

Do not update the date without a content review. Delete an obsolete document, or mark it obsolete and link to its replacement.

List all review dates:

```bash
git grep -n 'last_reviewed:' -- docs/en docs/ru
```

## Verification

`cmd/repoquality` lists the tracked paths with `git ls-files`. It then reads the content of each path from the working tree with `os.ReadFile`. The gate therefore checks unstaged edits of tracked files, but it does not see untracked files.

Add new files before you run the gate:

```bash
git add docs/en docs/ru docs/assets
```

Run the repository policy gate inside the [development container](../../../Containerfile.dev):

```bash
go run ./cmd/repoquality
```

Expected result: exit code `0` and one summary line.

```text
repoquality ok: <N> tracked files (<N> Go, <N> Markdown, <N> workflows)
```

A violation gives exit code `1` and one line for each diagnostic:

```text
docs/en/howto/example.md:1: [bilingual-doc-parity] missing Russian counterpart docs/ru/howto/example.md
```

Before a merge request, run the full suite from the host. The target starts the container itself:

```bash
make podman-ci
```
