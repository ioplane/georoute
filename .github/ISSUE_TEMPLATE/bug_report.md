---
name: Bug report
about: Report a defect in georoute behavior
title: "bug: <short summary>"
labels: ["bug"]
assignees: []
---

## Summary

<!-- State in one sentence what happens and what you expected. -->

## Reproduction

1.
2.
3.

## Observed vs. expected

- **Observed:**
- **Expected:**

## Environment

- `georoute --version`:
- `go version`:
- OS and kernel (`uname -a`):
- FRR version (`vtysh -c 'show version'`):
- nftables version (`nft --version`):

## Diagnostic output

<details><summary>Redacted FRR config between markers</summary>

```text
  ! BEGIN-RU-FEED-V4
  ! END-RU-FEED-V4
```

</details>

<details><summary><code>nft list table inet pbr</code></summary>

```text
table inet pbr { ... }
```

</details>

<details><summary><code>journalctl -u georoute@ru.service --no-pager -n 100</code></summary>

```text
...
```

</details>
