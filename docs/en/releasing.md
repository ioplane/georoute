---
owner: "@dantte-lp"
last_reviewed: "2026-12-27"
status: "active"
---

# Dual-host mirroring and release protocol

This contract defines how `georoute` maintains identical single-parent Git history across its primary planning remote (`origin`) and its public distribution repository (`github`, `https://github.com/ioplane/georoute`), verifies release pull requests, and publishes SHA-256 checksummed release artifacts and CycloneDX/SPDX SBOMs without duplicate publisher runs.

## Architecture and release flow

```mermaid
flowchart LR
    Topic["Topic Branch (<type>/<slug>)"] -->|"make podman-ci"| FFMerge["Primary Remote Fast-Forward Merge (merge_method=ff)"]
    FFMerge -->|"git push github main"| Mirror["GitHub main (requiresLinearHistory: true)"]
    Mirror --> VerifyMain["release-please.yml: Pre-Tag Gates + Pending-Head & Tip Guards"]
    VerifyMain --> RP["Release Please (Draft PR hold until GA audit)"]
    RP -->|"gh workflow run ci.yml --ref release-please--branches--main"| PRChecks["Required Status Checks (2/2 SUCCESS)"]
    PRChecks -->|"Changelog dedup + Ready + Merge"| Tag["Tag vX.Y.Z + GitHub Release (SHA-bound)"]
    Tag --> GoReleaser["Single Publisher: GoReleaser Archives, deb/rpm/apk/archlinux/pkg, SHA256SUMS, SBOMs, GHCR OCI"]
    GoReleaser --> Helm["cmd/cimetadata helm-publish"]
    GoReleaser -.->|"On partial failure: release.yml workflow_dispatch"| Recovery["Verified Recovery & Post-Publish Asset Audit"]
```

## 1. Linear dual-host merge and author identity contract

1. **Fast-forward merge parity:** The primary planning project (`origin`) enforces `merge_method=ff` and `autoclose_referenced_issues=true`. Because CI executes on GitHub Actions Blacksmith runners without a tracked `.gitlab-ci.yml`, `only_allow_merge_if_pipeline_succeeds` is `false` on `origin`; every merge request must pass `make podman-ci` inside the pinned container image before fast-forward merge and must pass GitHub Actions CI immediately upon mirroring.
2. **Author identity binding:** Before committing or pushing to either remote, verify both the Git commit identity and the active GitHub CLI session so the identical linear commit SHA binds to `@dantte-lp` on both hosts:

   ```bash
   git config --show-origin --show-scope --get user.email
   gh auth status --hostname github.com
   ```

   Commits must use `Pavel Lavrukhin <46395539+dantte-lp@users.noreply.github.com>`.
3. **Issue closure lives in the MR body, never in the commit message:** Put tracker closing directives (`Closes #<iid>`) in the merge request description on `origin`, never in Git commit messages. Commit subjects and bodies follow English Conventional Commits 1.0.0 so mirrored history on `github` carries zero internal tracker IDs or scoped workflow labels.

## 2. Machine gates in `cmd/repoquality`

`cmd/repoquality` enforces three unconditional history/content gates on every CI run plus an explicit dual-host ref-equality gate used during mirror preflight and post-release checks:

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

On GitHub `pull_request` events, `ci.yml` passes `GEOROUTE_PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}` to `cmd/repoquality`, allowing GitHub's synthetic `refs/pull/<N>/merge` integration checkout to be verified against `main` while enforcing single-parent linearity across every commit of the PR branch itself.

Because `googleapis/release-please-action` uses the repository `GITHUB_TOKEN`, GitHub suppresses automatic `pull_request` workflow cascades on bot-pushed commits, and `first_time_contributors` fork/bot approval rules place bot-attributed `pull_request` runs into `ACTION_REQUIRED`.

To keep the release pull request held safely during active wave development and ensure both required status checks run deterministically on its `HEAD`:

1. **Automatic Draft hold:** [../../release-please-config.json](../../release-please-config.json) sets `"draft-pull-request": true`. Existing release PRs must remain in `Draft` (`gh pr ready --undo <pr>`) until the final release qualification gate closes.
2. **Triggering required checks on the Release PR `HEAD`:** [../../.github/workflows/ci.yml](../../.github/workflows/ci.yml) enables `workflow_dispatch`. Trigger both required checks as an authenticated maintainer against the release branch:

   ```bash
   gh workflow run ci.yml --ref release-please--branches--main
   ```

   Pushing the final bilingual changelog cleanup commit to `release-please--branches--main` as `@dantte-lp` also triggers `pull_request` checks directly on the integration merge commit without `ACTION_REQUIRED`.

## 4. Single release publisher and partial-failure recovery

### Single automatic publisher and SHA binding

- [../../.github/workflows/release-please.yml](../../.github/workflows/release-please.yml) is the **sole automatic release publisher** and shares the serialized `release-publication` concurrency group with [../../.github/workflows/release.yml](../../.github/workflows/release.yml).
- Every push to `main` first runs job `verify`, executing the pre-tag checks (`go mod verify`, `cmd/repoquality`, `cmd/cimetadata verify-pending-release-head`, `actionlint`, `cmd/cimetadata helm-check`, `go vet`, `golangci-lint` `v2.16.0`, `govulncheck`, `go test -race`, `cmd/repoquality -coverage-profile=coverage.out`, and `goreleaser check`) and exporting `verified_sha: ${{ github.sha }}`.
- `verify-pending-release-head` fails closed if an older untagged release commit or merged `autorelease: pending` PR (across all paginated GitHub API results) precedes `HEAD`. Job `release-please` queries the live remote tip (`git ls-remote --exit-code origin refs/heads/main`) via `cmd/cimetadata verify-main-tip`, runs `googleapis/release-please-action` with `skip-github-release: true` only when the live remote tip still matches `verified_sha` (so `Release Please` maintains the draft PR without ever creating tags itself), and then runs `cmd/cimetadata publish-verified-release` to bind tag `refs/tags/vX.Y.Z` and the GitHub Release directly to `verified_sha` (`target_commitish == verified_sha`), with automatic tag rollback if release creation fails.
- Job `release-please` depends on `needs: verify`. When a Release Please PR is merged (`release_created == 'true'`), job `goreleaser` checks out `${{ needs.release-please.outputs.tag_name }}`, executes `cmd/cimetadata verify-release-tag` to prove `HEAD == refs/tags/<tag> == verified_sha`, and builds in an uncached environment (`GOCACHEPROG=""`, `GOENV="off"`, isolated `${{ runner.temp }}` caches, `cmd/cimetadata clean-buildkitd`) to publish the archives and packages listed below, `SHA256SUMS`, Syft CycloneDX/SPDX SBOMs, and multi-arch (`linux/amd64`, `linux/arm64`) OCI images to `ghcr.io/ioplane/georoute`.

### Release assets

| OS | Architectures | Downloads |
|---|---|---|
| Linux (`linux`) | `amd64`, `arm64` | `.tar.gz`, `.deb`, `.rpm`, Alpine `.apk`, Arch Linux `.pkg.tar.zst` |
| FreeBSD (`freebsd`) | `amd64`, `arm64` | `.tar.gz`, `.pkg` for `pkg(8)` |
| OpenBSD (`openbsd`), macOS (`darwin`) | `amd64`, `arm64` | `.tar.gz` |

Every archive and package includes `georoute.1.gz`. GitHub Releases also provides
`SHA256SUMS` and two SBOMs per archive, one in CycloneDX format and one in SPDX format.

In the [GoReleaser configuration](../../.goreleaser.yml), only `.deb` and `.rpm` depend on systemd. Linux archives place the manual under `usr/share/man/man1/`. Other archives use `share/man/man1/`. FreeBSD packages install under `/usr/local`. Check that both `georoute_<ver>_freebsd_amd64.pkg` and `georoute_<ver>_freebsd_arm64.pkg` appear in the GitHub Release and `SHA256SUMS`.

### Helm chart

For releases that include `deploy/helm/georoute/Chart.yaml`, both workflows run
`cmd/cimetadata helm-publish` after `goreleaser release --clean`.
Release Recovery skips Helm setup, validation and publication for earlier tags.
For tag `vX.Y.Z`, the command sets both `version` and `appVersion` to `X.Y.Z`.
It pushes the [Kubernetes chart](helm.md) to `oci://ghcr.io/ioplane/charts/georoute`
and writes the OCI manifest digest to `dist/helm-digests.txt`.

Check the GitHub Release for both `georoute-X.Y.Z.tgz` and `georoute-X.Y.Z.tgz.sha256`.
Run `sha256sum -c georoute-X.Y.Z.tgz.sha256` in the download directory.
The chart archive has its own checksum. Recovery replaces one asset at a time.
After an interruption, rerun `release.yml` for the same tag and verify both files.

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

The FreeBSD package includes `/usr/local/etc/georoute/georoute.env.example`. Pass environment variables to the process explicitly. Create `/var/db/georoute` with mode `0700` and the service account as owner. Choose one scheduler. For periodic updates with [daemon(8)](https://man.freebsd.org/cgi/man.cgi?query=daemon&sektion=8), run this command as the service account.

```bash
daemon -o /var/db/georoute/log /usr/local/bin/georoute --country=UZ --target=file --mode=render --refresh-interval=12h --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

For two one-shot runs each day with [cron(8)](https://docs.freebsd.org/en/books/handbook/config/#configtuning-cron), add this entry to the service account’s crontab.

```text
0 0,12 * * * /usr/local/bin/georoute --country=UZ --target=file --mode=render --lock-file=/var/db/georoute/uz.lock --cache-file=/var/db/georoute/uz.json.gz --last-success-file=/var/db/georoute/uz.ok --target-output=/var/db/georoute/uz.txt
```

### Deterministic recovery after partial publication failure

[../../.github/workflows/release.yml](../../.github/workflows/release.yml) (`Release Recovery`) triggers **only** via manual `workflow_dispatch` (`inputs.tag`), never on automatic `push: tags`. Pushing tags to mirror remotes never causes a duplicate `GoReleaser` run.

Note that `replace_existing_artifacts: true` in [../../.goreleaser.yml](../../.goreleaser.yml) replaces conflicting GitHub Release assets sequentially (delete-then-upload per asset) rather than in a single multi-file transaction; an interrupted recovery run must therefore be re-dispatched to completion and audited before announcing the release.

If `release-please` created tag `vX.Y.Z` and `goreleaser` failed partway through:

1. Dispatch the recovery workflow for the confirmed SemVer tag:

   ```bash
   gh workflow run release.yml -f tag=v2.2.0
   ```

   In `release.yml`, the `verify` job runs `cmd/cimetadata verify-recovery-tag` from trusted `main`.
   It checks that `inputs.tag` follows SemVer 2.0.0, belongs to the history of `origin/main` and has a non-draft GitHub Release.
   It rejects older stable tags that would roll back `ghcr.io/ioplane/georoute:latest`.
   The job runs all applicable verification gates on the resolved commit SHA.
   Before `goreleaser release --clean`, `publish` checks that the tag still resolves to the same 40-character SHA (`REQUIRE_EXPECTED_SHA=true`).
2. Verify the complete published artifact bundle before closing the release gate:
   - Download `SHA256SUMS`, all eight `.tar.gz` archives, eight Linux packages, both FreeBSD packages and all other files listed in `SHA256SUMS` from the GitHub Release and verify `sha256sum -c SHA256SUMS`.
   - Confirm that CycloneDX (`.cdx.json`) and SPDX (`.spdx.json`) SBOMs are attached and non-empty for every archive.
   - Inspect the GHCR multi-arch OCI manifest (`docker buildx imagetools inspect ghcr.io/ioplane/georoute:v2.2.0`) to confirm both `linux/amd64` and `linux/arm64` digests.
3. Mirror `main` and tag `vX.Y.Z` back to `origin` and verify branch and tag SHA parity inside the pinned container:

   ```bash
   git fetch github main refs/tags/v2.2.0:refs/remotes/github/tags/v2.2.0
   git push origin github/main:refs/heads/main refs/remotes/github/tags/v2.2.0:refs/tags/v2.2.0
   git fetch origin main refs/tags/v2.2.0:refs/remotes/origin/tags/v2.2.0
   git tag -f v2.2.0 refs/remotes/github/tags/v2.2.0
   podman run --rm --memory=2g --cpus=2 --pids-limit=256 \
     -v "$(pwd):/workspace" -w /workspace \
     localhost/georoute-dev:go1.27.5-trixie \
     go run ./cmd/repoquality --require-equal-refs="origin/main,github/main;refs/remotes/origin/tags/v2.2.0,refs/remotes/github/tags/v2.2.0;refs/tags/v2.2.0,refs/remotes/github/tags/v2.2.0"
   ```

## 5. Final in-place changelog cleanup before release merge

Never close and recreate a Release Please PR for cosmetic formatting. After the final engineering commit of the milestone reaches `main` and `Release Please` finishes its last automatic update to `release-please--branches--main`:

1. Fetch and check out `release-please--branches--main` locally.
2. Deduplicate repeated semantic entries in `CHANGELOG.md` and synchronize the Russian counterpart `CHANGELOG.ru.md` so every release section matches 1:1.
3. Run `make podman-ci` inside the pinned container image to verify `cmd/repoquality` (`bilingual-doc-parity`, `no-broken-doc-link`, `no-private-leak`).
4. Commit and push the cleanup to `release-please--branches--main` under `46395539+dantte-lp@users.noreply.github.com`, update the PR body in place (`gh pr edit 44 --body-file ...`) if duplicate lines remain in the generated summary, wait for both required status checks (`Lint, Policy, Vuln & Race Tests` and `GoReleaser Configuration Check`) to report `SUCCESS`, mark the PR ready (`gh pr ready 44`), merge linearly into `main`, and mirror `main` + `vX.Y.Z` back to `origin`.
