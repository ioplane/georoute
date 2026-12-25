<!--
Use a Conventional Commits subject:
  type(scope): concise summary
Allowed types: feat, fix, perf, sec, refactor, docs, test, build, ci, chore.
-->

## Summary

<!-- State what changed and link the issue (Closes #N). -->

## Verification

- [ ] `make podman-ci` (or container gates: `golangci-lint`, `govulncheck`, `go test -race`, `cmd/repoquality`) passed with zero findings.
- [ ] Bilingual documentation (`docs/en/` and `docs/ru/`) updated in parity if flags or behavior changed.
- [ ] Only RFC 5737 / RFC 3849 / RFC 5398 documentation addresses and ASNs appear in examples and tests.
- [ ] No secrets, private infrastructure hostnames, or automated generator trailers in commits or diff.

## Operational impact

<!-- State whether FRR reload, nftables scaffold reload, or systemd unit changes are required. -->
