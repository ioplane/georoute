---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "../templates/howto.md"
---

# How to `<complete one task>`

This guide is for `<audience, for example network operators>`. It shows how to `<complete one task>`. At the end, you have `<observable result, for example a verified CIDR file>`.

> Guidance: Replace each value in angle brackets. The example below renders a CIDR file. Replace it with your task and delete all guidance blocks.

## Prerequisites

> Guidance: List versions, permissions, files and network access. Give a check for each item that can fail.

- Linux host with `georoute` in `/usr/local/bin`.
- Permission to run `sudo`.
- HTTPS access to the prefix source.
- Existing directory `/var/lib/georoute`.
- Unused output path `/var/lib/georoute/uz-preview.txt`. Step 3 checks it.

## Procedure overview

> Guidance: Show the main path and the failure path. Keep commands out of the diagram.

```mermaid
flowchart LR
    Version["Check the version"] --> DryRun["Run a dry run"]
    DryRun --> Result{"Exit code 0?"}
    Result -->|"No"| Stop["Stop and correct the cause"]
    Result -->|"Yes"| Free{"Is the output path unused?"}
    Free -->|"No"| Stop
    Free -->|"Yes"| Render["Render the file"]
    Render --> Check["Verify the file"]
```

## Steps

> Guidance: Write one action in each step. Put commands in `bash` blocks and output in `text` blocks.

1. Check the installed version:

   ```bash
   georoute --version
   ```

   Expected output:

   ```text
   <VERSION>
   ```

2. Check the source and the prefix cover without writing files:

   ```bash
   sudo georoute --country=UZ --target=file --mode=render --dry-run
   ```

   Expected result: exit code `0`. If the command fails, correct the logged error before step 3.

3. Check that the output path is unused:

   ```bash
   sudo test ! -e /var/lib/georoute/uz-preview.txt
   ```

   Expected result: exit code `0`. Exit code `1` means that the file exists. In that case, select another path and use it in all later commands.

4. Render the CIDR file:

   ```bash
   sudo georoute --country=UZ --target=file --mode=render --target-output=/var/lib/georoute/uz-preview.txt
   ```

   Expected result: exit code `0`. GeoRoute replaces the file only after a successful cycle.

## Verification

> Guidance: Prove the result from the opening paragraph with an independent command.

Read the first lines of the file:

```bash
sudo head -n 3 /var/lib/georoute/uz-preview.txt
```

Expected output: one IPv4 prefix on each line. The addresses below are examples.

```text
192.0.2.0/24
198.51.100.0/24
203.0.113.0/24
```

## Rollback and cleanup

> Guidance: Give the commands that restore the initial state. Name each action that you cannot reverse. Never delete or replace a file that existed before the procedure.

> **Warning:** The next command deletes a file. Run it only if step 3 passed and step 4 created this file. Make sure that no other service reads it.

Delete the file:

```bash
sudo rm /var/lib/georoute/uz-preview.txt
```

Check that the file is gone:

```bash
sudo test ! -e /var/lib/georoute/uz-preview.txt
```

Expected result: exit code `0`. The source cache and the updated `last-success-uz` marker stay in place.
