package repoquality

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckLinearHistoryCommitMetadataAndEqualRefs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	gitRun := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Pavel Lavrukhin",
			"GIT_AUTHOR_EMAIL=46395539+dantte-lp@users.noreply.github.com",
			"GIT_COMMITTER_NAME=Pavel Lavrukhin",
			"GIT_COMMITTER_EMAIL=46395539+dantte-lp@users.noreply.github.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, out)
		}

		return strings.TrimSpace(string(out))
	}

	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	gitRun("init", "-b", "main")
	writeFile("go.mod", "module github.com/ioplane/georoute\n\ngo 1.27.5\n")
	writeFile("cmd/georoute/main.go", "package main\n\nfunc main() {}\n")
	writeFile("cmd/grctl/main.go", "package main\n\nfunc main() {}\n")
	writeFile("docs/en/index.md", "# Docs\n\n```text\nok\n```\n")
	writeFile("docs/ru/index.md", "# Документация\n\n```text\nok\n```\n")
	gitRun("add", ".")
	gitRun("commit", "-m", "chore: initial commit")

	// Historical pre-anchor merge commit with "Closes #7" is allowed prior to anchorSHA.
	gitRun("checkout", "-b", "legacy-feature")
	writeFile("docs/en/a.md", "# A\n")
	writeFile("docs/ru/a.md", "# А\n")
	gitRun("add", ".")
	gitRun("commit", "-m", "feat: legacy change (Closes #7)")
	gitRun("checkout", "main")
	gitRun("merge", "--no-ff", "-m", "Merge branch 'legacy-feature' into 'main'", "legacy-feature")
	anchorSHA := gitRun("rev-parse", "HEAD")

	// Unrelated side branch commit (not an ancestor of main) must fail B1 --is-ancestor check.
	gitRun("checkout", "--orphan", "unrelated-anchor")
	gitRun("commit", "--allow-empty", "-m", "chore: unrelated root")
	unrelatedSHA := gitRun("rev-parse", "HEAD")
	gitRun("checkout", "main")

	// Clean post-anchor linear commit (even with \x1e in body) must pass via NUL-delimited log.
	writeFile("docs/en/b.md", "# B\n")
	writeFile("docs/ru/b.md", "# Б\n")
	gitRun("add", ".")
	gitRun("commit", "-m", "feat(release): add clean single-parent change\n\nNote\x1eRecord separator safe")
	cleanSHA := gitRun("rev-parse", "HEAD")
	gitRun("branch", "mirror-sync", cleanSHA)

	report, err := CheckRepository(context.Background(), Options{
		Root:              dir,
		LinearHistoryBase: anchorSHA,
		EqualRefs:         []RefPair{{Left: "main", Right: "mirror-sync"}},
		CheckGitHistory:   true,
	})
	if err != nil {
		t.Fatalf("CheckRepository clean post-anchor linear commit failed: %v", err)
	}
	if len(report.Diagnostics) != 0 {
		t.Fatalf("expected 0 diagnostics on clean linear history, got %+v", report.Diagnostics)
	}

	// B1: Missing anchor SHA and non-ancestor anchor SHA must both fail closed.
	for _, badAnchor := range []string{
		"ffffffffffffffffffffffffffffffffffffffff",
		unrelatedSHA,
		"ROOT", // ROOT forbidden when AllowSyntheticRoot is false!
	} {
		badAnchorRep, anchorErr := CheckRepository(context.Background(), Options{
			Root:              dir,
			LinearHistoryBase: badAnchor,
			CheckGitHistory:   true,
		})
		if anchorErr != nil {
			t.Fatalf("CheckRepository(%s) error: %v", badAnchor, anchorErr)
		}
		if len(badAnchorRep.Diagnostics) != 1 || badAnchorRep.Diagnostics[0].Rule != ruleLinearGitHistory {
			t.Fatalf("anchor %q: expected 1 %s diagnostic, got %+v",
				badAnchor, ruleLinearGitHistory, badAnchorRep.Diagnostics)
		}
	}

	// 1. Mirror divergence must fail mirror-ref-parity.
	gitRun("commit", "--allow-empty", "-m", "chore: advance main past mirror")
	divDiags, err := CheckEqualRefs(context.Background(), dir, []RefPair{
		{Left: "main", Right: "mirror-sync"},
		{Left: "main", Right: "refs/heads/nonexistent"},
		{Left: "", Right: "main"},
	})
	if err != nil {
		t.Fatalf("CheckEqualRefs error: %v", err)
	}
	if len(divDiags) != 3 {
		t.Fatalf("expected 3 mirror-ref-parity diagnostics, got %+v", divDiags)
	}

	// 2. Internal tracker closing directive or scoped label after anchorSHA must fail no-internal-commit-metadata.
	for _, badBody := range []string{
		"fix(app): guard flags\n\nCloses #12",
		"fix(app): guard flags\n\nRelated to #37",
		"chore(plan): sync labels workflow::in-progress",
		"chore(plan): tracker Beads: geo-12",
	} {
		gitRun("reset", "--hard", cleanSHA)
		gitRun("commit", "--allow-empty", "-m", badBody)
		badRep, badErr := CheckRepository(context.Background(), Options{
			Root:              dir,
			LinearHistoryBase: anchorSHA,
			CheckGitHistory:   true,
		})
		if badErr != nil {
			t.Fatalf("CheckRepository(%q) error: %v", badBody, badErr)
		}
		if len(badRep.Diagnostics) != 1 || badRep.Diagnostics[0].Rule != ruleNoInternalCommitMeta {
			t.Fatalf("body %q: expected 1 %s diagnostic, got %+v",
				badBody, ruleNoInternalCommitMeta, badRep.Diagnostics)
		}
	}

	// 3. B2: GitHub synthetic pull_request merge commit passes when PullRequestHeadSHA matches 2nd parent
	// and PR commits are single-parent, but fails when PullRequestHeadSHA is mismatched or PR has a merge commit!
	gitRun("reset", "--hard", cleanSHA)
	gitRun("checkout", "-b", "pr/clean-linear")
	writeFile("docs/en/c.md", "# C\n")
	writeFile("docs/ru/c.md", "# С\n")
	gitRun("add", ".")
	gitRun("commit", "-m", "feat(release): clean linear PR commit")
	prHeadSHA := gitRun("rev-parse", "HEAD")

	gitRun("checkout", "main")
	writeFile("docs/en/m.md", "# M\n")
	writeFile("docs/ru/m.md", "# М\n")
	gitRun("add", ".")
	gitRun("commit", "-m", "feat(main): concurrent linear main commit")
	mainHeadSHA := gitRun("rev-parse", "HEAD")

	// Simulate GitHub Actions refs/pull/<N>/merge synthetic checkout
	gitRun("checkout", "--detach", mainHeadSHA)
	gitRun("merge", "--no-ff", "-m", "Merge "+prHeadSHA+" into "+mainHeadSHA, prHeadSHA)

	// Without PullRequestHeadSHA (push mode), 2-parent merge commit is rejected!
	pushModeRep, err := CheckRepository(context.Background(), Options{
		Root:              dir,
		LinearHistoryBase: anchorSHA,
		CheckGitHistory:   true,
	})
	if err != nil {
		t.Fatalf("push mode CheckRepository error: %v", err)
	}
	if len(pushModeRep.Diagnostics) != 1 || pushModeRep.Diagnostics[0].Rule != ruleLinearGitHistory {
		t.Fatalf("expected 1 %s diagnostic in push mode, got %+v", ruleLinearGitHistory, pushModeRep.Diagnostics)
	}

	// With matching PullRequestHeadSHA (pull_request mode), synthetic merge passes while checking PR lineage!
	prModeRep, err := CheckRepository(context.Background(), Options{
		Root:               dir,
		PullRequestHeadSHA: prHeadSHA,
		LinearHistoryBase:  anchorSHA,
		CheckGitHistory:    true,
	})
	if err != nil {
		t.Fatalf("pr mode CheckRepository error: %v", err)
	}
	if len(prModeRep.Diagnostics) != 0 {
		t.Fatalf("expected 0 diagnostics in valid PR synthetic merge mode, got %+v", prModeRep.Diagnostics)
	}

	// Spoofed PullRequestHeadSHA (pointing to cleanSHA instead of second parent prHeadSHA) must fail closed!
	spoofRep, err := CheckRepository(context.Background(), Options{
		Root:               dir,
		PullRequestHeadSHA: cleanSHA,
		LinearHistoryBase:  anchorSHA,
		CheckGitHistory:    true,
	})
	if err != nil {
		t.Fatalf("spoof PR CheckRepository error: %v", err)
	}
	if len(spoofRep.Diagnostics) != 1 || spoofRep.Diagnostics[0].Rule != ruleLinearGitHistory {
		t.Fatalf("expected 1 %s diagnostic on spoofed PullRequestHeadSHA, got %+v",
			ruleLinearGitHistory, spoofRep.Diagnostics)
	}

	// 4. Shallow clone must fail linear-git-history fail-closed.
	gitRun("checkout", "main")
	shallowDir := filepath.Join(t.TempDir(), "shallow")
	cloneCmd := exec.CommandContext(
		context.Background(),
		"git",
		"clone",
		"--depth=1",
		"file://"+dir,
		shallowDir,
	)
	if out, cloneErr := cloneCmd.CombinedOutput(); cloneErr != nil {
		t.Fatalf("shallow clone failed: %v (%s)", cloneErr, out)
	}
	shallowRep, err := CheckRepository(context.Background(), Options{
		Root:              shallowDir,
		LinearHistoryBase: anchorSHA,
		CheckGitHistory:   true,
	})
	if err != nil {
		t.Fatalf("CheckRepository shallow clone error: %v", err)
	}
	if len(shallowRep.Diagnostics) == 0 || shallowRep.Diagnostics[0].Rule != ruleLinearGitHistory {
		t.Fatalf("expected shallow clone linear-git-history diagnostic, got %+v", shallowRep.Diagnostics)
	}
}
