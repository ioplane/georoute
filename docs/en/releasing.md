---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
doc_type: "howto"
template: "templates/howto.md"
---

# Dual-host mirroring and release protocol

This guide is for maintainers who publish `georoute` releases. It defines how to mirror one linear Git history to two hosts, check the release pull request and publish the release. At the end, both hosts hold the same commit and tag, and users can verify every published file.

The primary planning remote is `origin`. The public distribution repository is `github` (`https://github.com/ioplane/georoute`). Each release contains SHA-256 checksums and CycloneDX and SPDX SBOMs. Only one publisher runs for each tag.

## Architecture and release flow

The supply chain diagram shows how one commit becomes signed and attested files.

![Release supply chain of georoute from the merge request to the signed artifacts](../assets/release-supply-chain.svg)

The flowchart shows the maintainer gates and the recovery path.

```mermaid
flowchart LR
    Topic["Topic branch"] -->|"Container gate"| FFMerge["Fast-forward merge on origin"]
    FFMerge -->|"Push"| Mirror["GitHub main with linear history"]
    Mirror --> VerifyMain["Pre-tag gates, pending-head guard and tip guard"]
    VerifyMain --> RP["Release Please PR held as Draft"]
    RP -->|"Manual CI run"| PRChecks["Two required status checks"]
    PRChecks -->|"Changelog cleanup, Ready, merge"| Tag["Tag and GitHub Release bound to one SHA"]
    Tag --> GoReleaser["GoReleaser: archives, packages, SHA256SUMS, SBOMs, OCI images"]
    GoReleaser --> Helm["Helm chart publication"]
    Helm --> Attest["SLSA Build Provenance"]
    Attest --> Sign["Cosign signatures"]
    GoReleaser -.->|"Partial failure"| Recovery["Manual recovery and asset audit"]
```

## Prerequisites

- Push access to `origin` and `github`, and an authenticated `gh` session.
- The pinned development image `localhost/georoute-dev:go1.27.5-trixie`.
- `cosign`, `sha256sum` and `docker buildx` to check the published files.

## 1. Linear dual-host merge and author identity contract

1. **Fast-forward merge parity:** The primary planning project (`origin`) enforces `merge_method=ff` and `autoclose_referenced_issues=true`.
   - CI runs on GitHub Actions Blacksmith runners, and the repository does not track `.gitlab-ci.yml`. For this reason, `only_allow_merge_if_pipeline_succeeds` is `false` on `origin`.
   - Every topic branch (`<type>/<slug>`) must pass `make podman-ci` before the fast-forward merge. Run this target on the host. It starts the pinned container and runs `make ci` inside it.
   - The merged commit must pass GitHub Actions CI immediately after mirroring (`git push github main`).
2. **Author identity binding:** Before you commit or push to either remote, check the Git commit identity and the active GitHub CLI session. The same linear commit SHA must bind to `@dantte-lp` on both hosts:

   ```bash
   git config --show-origin --show-scope --get user.email
   gh auth status --hostname github.com
   ```

   Commits must use `Pavel Lavrukhin <46395539+dantte-lp@users.noreply.github.com>`.
3. **Issue closure lives in the MR body, never in the commit message:** Put tracker closing directives (`Closes #<iid>`) in the merge request description on `origin`. Never put them in Git commit messages. Commit subjects and bodies follow English Conventional Commits 1.0.0. The mirrored history on `github` carries zero internal tracker IDs and scoped workflow labels.

## 2. Machine gates in `cmd/repoquality`

`cmd/repoquality` enforces three unconditional history and content gates on every CI run. A fourth, explicit gate checks that refs are equal on both hosts during mirror preflight and post-release checks:

| Rule ID | Execution mode | Checked scope | Enforced invariant |
|---|---|---|---|
| `linear-git-history` | Always on | `e2292a4267899017e2678b91e155d821f3022522..HEAD` (or `..<PR_HEAD_SHA>` on GitHub `pull_request` synthetic merges) | Fails closed if the repository is a shallow clone (`fetch-depth` must be `0`), if the anchor commit is missing or not an ancestor, or if any commit has more than one parent (`0` new merge commits after `e2292a4`). |
| `no-internal-commit-metadata` | Always on | `e2292a4267899017e2678b91e155d821f3022522..HEAD` (or `..<PR_HEAD_SHA>`) | Rejects internal tracker directives (`Closes #N`, `Fixes #N`, `Related to #N`) and scoped labels (`workflow::`, `agent::`, `priority::`, `component::`, `type::`, `project::`) in commit bodies. |
| `no-private-leak` | Always on | All tracked files, PR body, `HEAD`, and tags | Rejects `.gitlab-ci.yml`, private domains, legacy identities, non-RFC 5737/3849/5398 test literals, and generator attribution trailers. |
| `mirror-ref-parity` | Explicit via `--require-equal-refs` | Arbitrary semicolon-separated `<refA>,<refB>` pairs | Verifies during dual-host preflight and post-release checks that mirrored branches and tags resolve to the exact same 40-character commit SHA. |

Run the dual-host parity check inside the pinned development container after mirroring `main`:

```bash
git fetch origin main --tags
git fetch github main --tags
podman run --rm --memory=2g --cpus=2 --pids-limit=256 \
  -v "$(pwd):/workspace" -w /workspace \
  localhost/georoute-dev:go1.27.5-trixie \
  go run ./cmd/repoquality --require-equal-refs=origin/main,github/main
```

## 3. Release Please Draft hold and required status checks

Branch protection on `github.com/ioplane/georoute` (`main`) enforces `requiresLinearHistory: true` and two required status checks defined in [../../.github/workflows/ci.yml](../../.github/workflows/ci.yml):

- `Lint, Policy, Vuln & Race Tests`
- `GoReleaser Configuration Check`

Both required checks run on x86_64. The additional `Race Tests & Static Build (arm64)` job runs `go vet`,
race tests and coverage checks on a native Blacksmith ARM64 runner, then builds a static `linux/arm64` binary.

On GitHub `pull_request` events, `ci.yml` passes `GEOROUTE_PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}` to `cmd/repoquality`. The gate then checks GitHub's synthetic `refs/pull/<N>/merge` checkout against `main`. It still enforces single-parent linearity for every commit of the PR branch.

The release pull request needs a manual CI run for two reasons:

- `googleapis/release-please-action` uses the repository `GITHUB_TOKEN`. GitHub suppresses automatic `pull_request` workflow cascades on commits that the bot pushes.
- The `first_time_contributors` approval rules for forks and bots put `pull_request` runs of the bot into `ACTION_REQUIRED`.

Hold the release pull request during development and run both required status checks on its `HEAD`:

1. **Automatic Draft hold:** [../../release-please-config.json](../../release-please-config.json) sets `"draft-pull-request": true`. Existing release PRs must remain in `Draft` (`gh pr ready --undo <pr>`) until the final release qualification gate closes.
2. **Triggering required checks on the Release PR `HEAD`:** [../../.github/workflows/ci.yml](../../.github/workflows/ci.yml) enables `workflow_dispatch`. Trigger both required checks as an authenticated maintainer against the release branch:

   ```bash
   gh workflow run ci.yml --ref release-please--branches--main
   ```

   Pushing the final bilingual changelog cleanup commit to `release-please--branches--main` as `@dantte-lp` also triggers `pull_request` checks directly on the integration merge commit without `ACTION_REQUIRED`.

## 4. Single release publisher and partial-failure recovery

### Single automatic publisher and SHA binding

- [../../.github/workflows/release-please.yml](../../.github/workflows/release-please.yml) is the **sole automatic release publisher** and shares the serialized `release-publication` concurrency group with [../../.github/workflows/release.yml](../../.github/workflows/release.yml).
- Every push to `main` first runs job `verify`. The job exports `verified_sha: ${{ github.sha }}` and runs these pre-tag checks:
  - `go mod verify`, `go vet`, `golangci-lint` `v2.16.0` and `govulncheck`
  - `cmd/repoquality`, `go test -race` and `cmd/repoquality -coverage-profile=coverage.out`
  - `cmd/cimetadata verify-pending-release-head` and `cmd/cimetadata helm-check`
  - `actionlint` and `goreleaser check`
- `verify-pending-release-head` fails closed if an older untagged release commit or merged `autorelease: pending` PR precedes `HEAD`. It reads all paginated GitHub API results.
- Job `release-please` depends on `needs: verify` and runs these steps:
  1. `cmd/cimetadata verify-main-tip` queries the live remote tip (`git ls-remote --exit-code origin refs/heads/main`).
  2. `googleapis/release-please-action` runs with `skip-github-release: true` only when the live tip still matches `verified_sha`. `Release Please` maintains the draft PR and never creates tags itself.
  3. `cmd/cimetadata publish-verified-release` binds tag `refs/tags/vX.Y.Z` and the GitHub Release directly to `verified_sha` (`target_commitish == verified_sha`). If release creation fails, the command rolls back the tag.
- After the merge of a Release Please PR (`release_created == 'true'`), job `goreleaser` publishes the release:
  1. The job checks out `${{ needs.release-please.outputs.tag_name }}`.
  2. `cmd/cimetadata verify-release-tag` proves `HEAD == refs/tags/<tag> == verified_sha`.
  3. The job builds in an uncached environment (`GOCACHEPROG=""`, `GOENV="off"`, isolated `${{ runner.temp }}` caches, `cmd/cimetadata clean-buildkitd`).
  4. The job publishes the archives and packages listed below, `SHA256SUMS` and Syft CycloneDX/SPDX SBOMs. It pushes multi-arch (`linux/amd64`, `linux/arm64`) OCI images to `ghcr.io/ioplane/georoute`.

### Release assets

| Program | OS | Architectures | Downloads |
|---|---|---|---|
| `georoute` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `georoute` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` for `pkg(8)` |
| `georoute` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `grctl` | Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| `grctl` | FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` for `pkg(8)` |
| `grctl` | OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |
| `grctl` | Windows (`windows`) | `amd64`, `arm64` | `.zip` |

Releases after `v2.3.0` include `grctl`. Each archive and package includes the manual page of its program, `georoute.1.gz` or `grctl.1.gz`.
GitHub Releases also provides `SHA256SUMS` and two SBOMs per archive, one in CycloneDX format and one in SPDX format.

In the [GoReleaser configuration](../../.goreleaser.yml), only the `georoute` `.deb` and `.rpm` packages depend on systemd. The Linux archives of `georoute` place the manual under `usr/share/man/man1/`. All other archives, including every `grctl` archive, use `share/man/man1/`. FreeBSD packages install under `/usr/local`.

Check that these FreeBSD packages appear in the GitHub Release and `SHA256SUMS`. The `grctl` files apply only to releases after `v2.3.0`.

```text
georoute_<ver>_freebsd_amd64.pkg
georoute_<ver>_freebsd_arm64.pkg
grctl_<ver>_freebsd_amd64.pkg
grctl_<ver>_freebsd_arm64.pkg
```

### Verify SLSA Build Provenance and Cosign signatures

After publication, both workflows run `actions/attest` for the files in `dist/SHA256SUMS`
and the images in `dist/digests.txt`. [GoReleaser](https://goreleaser.com/customization/package/docker_digests/)
creates the second file when it publishes images. For Helm, the workflows also attest
the `.tgz` archive and the manifest listed in `dist/helm-digests.txt`.

The `cmd/cimetadata cosign-sign` command uses GitHub Actions OIDC without a persistent key.
It signs each OCI digest once per repository and attaches checksum signature bundles
to the GitHub Release. Recovery builds the signer from the same revision of `main`
as the validator.

Download `SHA256SUMS`, `SHA256SUMS.sigstore.json` and all listed files into one directory.
Replace `2.3.0` with your release version. Verify the list signature before checking file contents.
Repeat the attestation check for each archive, package and SBOM. Stop the release if any check fails.

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$' \
  SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify georoute_2.3.0_linux_amd64.tar.gz --repo ioplane/georoute
```

Expected result: each command exits with code `0`. The checksum output contains one `OK` line per file:

```text
georoute_2.3.0_linux_amd64.tar.gz: OK
```

For the multi-arch image, replace `<digest>` in both commands with the same 64 hexadecimal
digits of the OCI index's SHA-256 digest. Deploy that digest only if both checks pass.

```bash
gh attestation verify 'oci://ghcr.io/ioplane/georoute@sha256:<digest>' --repo ioplane/georoute
cosign verify 'ghcr.io/ioplane/georoute@sha256:<digest>' \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com \
  --certificate-identity-regexp='^https://github\.com/ioplane/georoute/\.github/workflows/(release-please|release)\.yml@refs/(heads/main|tags/v.*)$'
```

### Helm chart

For releases that include `deploy/helm/georoute/Chart.yaml`, both workflows run
`cmd/cimetadata helm-publish` after `goreleaser release --clean`.
Release Recovery skips Helm setup, validation and publication for earlier tags.
For tag `vX.Y.Z`, the command sets both `version` and `appVersion` to `X.Y.Z`.
It pushes the [Kubernetes chart](helm.md) to `oci://ghcr.io/ioplane/charts/georoute`
and writes the OCI manifest digest to `dist/helm-digests.txt`.

Download `georoute-X.Y.Z.tgz`, `georoute-X.Y.Z.tgz.sha256` and `georoute-X.Y.Z.tgz.sha256.sigstore.json`.
Follow the [Helm verification steps](helm.md) for the archive and the OCI chart.
Recovery replaces one asset at a time. After an interruption, rerun `release.yml` for the same tag
and repeat all signature, checksum and provenance checks.

### FreeBSD and OpenBSD

On FreeBSD and OpenBSD, use `--target=file` or `--target=gobgp-feed` with `--mode=render`,
`--target=iosxe` with render or apply, or `--target=frr --nft=false` with local FRR.
Set `--frr-conf`, `--vtysh-binary` and `--frr-reload-script` to the installed paths as needed.
Offline checks support `--verify-manifest` with `--verify-feed` and `--diff-prev` with `--diff-next`.
Only Linux supports nftables (`--nft=true`) and the supplied systemd units.

On FreeBSD, verify the checksum, replace `<ver>` with the version without `v` and choose
`amd64` or `arm64`. Run the installation as root.

```text
pkg add georoute_<ver>_freebsd_amd64.pkg
man georoute
```

The FreeBSD package of `georoute` includes `/usr/local/etc/georoute/georoute.env.example`. Pass environment variables to the process explicitly. Create `/var/db/georoute` with mode `0700` and the service account as owner. Choose one scheduler. For periodic updates with [daemon(8)](https://man.freebsd.org/cgi/man.cgi?query=daemon&sektion=8), run this command as the service account.

```bash
daemon -o /var/db/georoute/log /usr/local/bin/georoute --country=UZ --target=file --mode=render --refresh-interval=12h --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

For two one-shot runs each day with [cron(8)](https://docs.freebsd.org/en/books/handbook/config/#configtuning-cron), add this entry to the service account’s crontab.

```text
0 0,12 * * * /usr/local/bin/georoute --country=UZ --target=file --mode=render --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

### Deterministic recovery after partial publication failure

[../../.github/workflows/release.yml](../../.github/workflows/release.yml) (`Release Recovery`) triggers **only** via manual `workflow_dispatch` (`inputs.tag`), never on automatic `push: tags`. Pushing tags to mirror remotes never causes a duplicate `GoReleaser` run.

`replace_existing_artifacts: true` in [../../.goreleaser.yml](../../.goreleaser.yml) replaces conflicting GitHub Release assets one by one (delete-then-upload per asset). It does not use a single multi-file transaction. If a recovery run stops, dispatch it again until it completes. Audit the assets before you announce the release.

If `release-please` created tag `vX.Y.Z` and `goreleaser` failed partway through:

1. Dispatch the recovery workflow for the confirmed SemVer tag:

   ```bash
   gh workflow run release.yml --ref v2.3.0 -f tag=v2.3.0
   ```

   Use the same tag for `--ref` and `-f tag`. `--ref` selects the workflow file and commit
   for the run. The `tag` input alone does not set `github.sha`.
   SLSA provenance records the GitHub OIDC claim `claims.sha` as the source commit.
   The workflow passes `github.sha` as `WORKFLOW_SHA` and sets `REQUIRE_WORKFLOW_SHA_MATCH=true`.
   Both `verify` and `publish` stop if `github.sha` differs from the tag's commit (`resolved_sha`).
   Older tags run their own version of `release.yml` and may lack these checks.

   In `release.yml`, the `verify` job runs `cmd/cimetadata verify-recovery-tag` from trusted `main`.
   It checks that `inputs.tag` follows SemVer 2.0.0, belongs to the history of `origin/main` and has a non-draft GitHub Release.
   It rejects older stable tags that would roll back `ghcr.io/ioplane/georoute:latest`.
   The job runs all applicable verification gates on the resolved commit SHA.
   Before `goreleaser release --clean`, `publish` checks that the tag still resolves to the same 40-character SHA (`REQUIRE_EXPECTED_SHA=true`).
2. Verify the complete published artifact bundle before closing the release gate:
   - Verify the Cosign bundles and SLSA Build Provenance as described above. Skip Helm only for tags without a chart.
   - Download `SHA256SUMS` and all files that it lists from the GitHub Release. Run `sha256sum -c SHA256SUMS`.
   - Confirm the `georoute` files: eight `.tar.gz` archives, eight Linux packages and two FreeBSD packages.
   - For releases after `v2.3.0`, confirm the `grctl` files: eight `.tar.gz` archives, two `.zip` archives, eight Linux packages and two FreeBSD packages.
   - Confirm that CycloneDX (`.cdx.json`) and SPDX (`.spdx.json`) SBOMs are attached and non-empty for every archive.
   - Inspect the verified OCI index with `docker buildx imagetools inspect 'ghcr.io/ioplane/georoute@sha256:<digest>'`. Confirm the digests for `linux/amd64` and `linux/arm64`.
3. Mirror `main` and tag `vX.Y.Z` back to `origin` and verify branch and tag SHA parity inside the pinned container:

   ```bash
   git fetch github main refs/tags/v2.3.0:refs/remotes/github/tags/v2.3.0
   git push origin github/main:refs/heads/main refs/remotes/github/tags/v2.3.0:refs/tags/v2.3.0
   git fetch origin main refs/tags/v2.3.0:refs/remotes/origin/tags/v2.3.0
   git tag -f v2.3.0 refs/remotes/github/tags/v2.3.0
   podman run --rm --memory=2g --cpus=2 --pids-limit=256 \
     -v "$(pwd):/workspace" -w /workspace \
     localhost/georoute-dev:go1.27.5-trixie \
     go run ./cmd/repoquality --require-equal-refs="origin/main,github/main;refs/remotes/origin/tags/v2.3.0,refs/remotes/github/tags/v2.3.0;refs/tags/v2.3.0,refs/remotes/github/tags/v2.3.0"
   ```

## 5. Final in-place changelog cleanup before release merge

Never close and recreate a Release Please PR for cosmetic formatting. Wait until the final engineering commit of the milestone reaches `main`. `Release Please` must also finish its last automatic update to `release-please--branches--main`. Then clean up the changelog:

1. Fetch and check out `release-please--branches--main` locally.
2. Deduplicate repeated semantic entries in `CHANGELOG.md` and synchronize the Russian counterpart `CHANGELOG.ru.md` so every release section matches 1:1.
3. Run `make podman-ci` on the host. It starts the pinned container and runs `make ci` inside it, including `cmd/repoquality` (`bilingual-doc-parity`, `no-broken-doc-link`, `no-private-leak`).
4. Commit and push the cleanup to `release-please--branches--main` under `46395539+dantte-lp@users.noreply.github.com`.
5. If duplicate lines remain in the generated summary, update the PR body in place (`gh pr edit 44 --body-file ...`).
6. Wait until both required status checks (`Lint, Policy, Vuln & Race Tests` and `GoReleaser Configuration Check`) report `SUCCESS`.
7. Mark the PR ready (`gh pr ready 44`) and merge it linearly into `main`.
8. Mirror `main` and `vX.Y.Z` back to `origin`.
