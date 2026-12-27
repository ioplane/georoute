---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "template"
template: "../templates/README.md"
---

# Document templates

This catalog is for contributors who add a document to `georoute`. It helps them choose one template and create an English and Russian pair. The result is a pair with the structure that the [documentation standard](../standards/documentation.md) requires.

## Choose a template

```mermaid
flowchart TD
    Start{"What does the reader need?"}
    Start -->|"A decision or proposal"| Decided{"Is the decision ready to record?"}
    Decided -->|"Yes"| ADR["adr.md"]
    Decided -->|"No, it needs review"| RFC["rfc.md"]
    Start -->|"Steps to follow"| Live{"Does it operate or recover a live environment?"}
    Live -->|"Yes"| Runbook["runbook.md"]
    Live -->|"No"| Howto["howto.md"]
    Start -->|"Exact values"| Reference["reference.md"]
    Start -->|"An explanation of the design"| Architecture["architecture.md"]
```

| Template | Reader question | Directory of the new document |
|---|---|---|
| [architecture.md](architecture.md) | Why does it work this way? | `docs/{en,ru}/architecture/` |
| [howto.md](howto.md) | How do I complete this task? | `docs/{en,ru}/howto/` |
| [reference.md](reference.md) | What is the exact flag, field or code? | `docs/{en,ru}/reference/` |
| [runbook.md](runbook.md) | How do I operate or recover this environment? | `docs/{en,ru}/runbooks/` |
| [adr.md](adr.md) | What was decided, and why? | `docs/{en,ru}/adr/` |
| [rfc.md](rfc.md) | What change is proposed? | `docs/{en,ru}/rfc/` |

## Create a document pair

The example creates a guide with the slug `render-cidr-file`. Replace the slug and the template name for your document.

1. Create the target directories:

   ```bash
   mkdir -p docs/en/howto docs/ru/howto
   ```

2. Copy the English template:

   ```bash
   cp docs/en/templates/howto.md docs/en/howto/render-cidr-file.md
   ```

3. Copy the Russian template:

   ```bash
   cp docs/ru/templates/howto.md docs/ru/howto/render-cidr-file.md
   ```

4. Replace the example content. Delete each block that starts with `Guidance:`.
5. Set `last_reviewed` to the date of your review in both files.
6. Add a link to the English and Russian index pages.
7. Add the pair to the Git index:

   ```bash
   git add docs/en/howto/render-cidr-file.md docs/ru/howto/render-cidr-file.md
   ```

8. Run the policy gate inside the development container:

   ```bash
   go run ./cmd/repoquality
   ```

   Expected result: exit code `0` and a line that starts with this text:

   ```text
   repoquality ok:
   ```

For an ADR or RFC, first allocate the number in the [ADR registry](../adr/README.md) or the [RFC registry](../rfc/README.md). Name the file `NNNN-<kebab-slug>.md`.

## Rules for the copy

- Keep the section order. A runbook also keeps its section numbers.
- Relative links in the templates work in every directory at the same depth, for example `docs/en/howto/`.
- For a document directly under `docs/en/`, shorten each relative link by one level.
- Change a template and its Russian counterpart in the same merge request.
