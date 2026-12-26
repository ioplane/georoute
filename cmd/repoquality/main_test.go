package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/ioplane/georoute/internal/repoquality"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestRunCLIExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	for _, badArgs := range [][]string{
		{"--unknown-flag"},
		{"--check-git-history=false"},
		{"--linear-history-base=HEAD"},
		{"--require-equal-refs="},
		{"--require-equal-refs=only-one-ref"},
		{"--require-equal-refs=;"},
		{"--require-equal-refs=HEAD,HEAD;"},
		{"unexpected-positional"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(badArgs, &out, &errBuf); code != 2 {
			t.Fatalf("args %v: code = %d, want 2 (stderr=%s)", badArgs, code, errBuf.String())
		}
	}

	// Real repository root contains DefaultLinearHistoryBase and must pass with HEAD==HEAD parity.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--root=../..", "--require-equal-refs=HEAD,HEAD"}, &out, &errBuf); code != 0 {
		t.Fatalf("real repository root code = %d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "repoquality ok:") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// Missing mirror ref on real repository must return exit code 1 with mirror-ref-parity.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--root=../..", "--require-equal-refs=HEAD,refs/heads/nonexistent-mirror"}, &out, &errBuf); code != 1 {
		t.Fatalf("missing mirror ref code = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "mirror-ref-parity") {
		t.Fatalf("expected mirror-ref-parity in stderr, got: %s", errBuf.String())
	}

	// Synthetic temp repo missing DefaultLinearHistoryBase and containing an untagged fence must fail closed (code 1).
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Pavel Lavrukhin",
			"GIT_AUTHOR_EMAIL=46395539+dantte-lp@users.noreply.github.com",
			"GIT_COMMITTER_NAME=Pavel Lavrukhin",
			"GIT_COMMITTER_EMAIL=46395539+dantte-lp@users.noreply.github.com",
		)
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, raw)
		}
	}
	git("init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(dir, "cmd", "georoute"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmd", "georoute", "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Doc\n\n```\nbad\n```\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "cmd/georoute/main.go", "README.md")
	git("commit", "-m", "chore: synthetic repo missing anchor")

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--root=" + dir}, &out, &errBuf); code != 1 {
		t.Fatalf("synthetic repo missing anchor code = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "linear-git-history") ||
		!strings.Contains(errBuf.String(), "no-untagged-code-fence") {
		t.Fatalf("expected both linear-git-history and no-untagged-code-fence in stderr, got: %s", errBuf.String())
	}

	verifySyntheticPRMergeCLI(t)
}

func verifySyntheticPRMergeCLI(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Pavel Lavrukhin",
			"GIT_AUTHOR_EMAIL=46395539+dantte-lp@users.noreply.github.com",
			"GIT_COMMITTER_NAME=Pavel Lavrukhin",
			"GIT_COMMITTER_EMAIL=46395539+dantte-lp@users.noreply.github.com",
		)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, raw)
		}

		return strings.TrimSpace(string(raw))
	}
	git("init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(dir, "cmd", "georoute"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmd", "georoute", "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Doc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "cmd/georoute/main.go", "README.md")
	git("commit", "-m", "chore: anchor commit")
	anchorSHA := git("rev-parse", "HEAD")

	git("checkout", "-b", "feat/pr", anchorSHA)
	git("commit", "--allow-empty", "-m", "feat: pr branch linear commit")
	prHeadSHA := git("rev-parse", "HEAD")

	git("checkout", "main")
	git("commit", "--allow-empty", "-m", "chore: advance main linearly")
	git("merge", "--no-ff", "-m", "Merge PR into main", prHeadSHA)

	// Without PullRequestHeadSHA, synthetic 2-parent merge HEAD must fail linear-git-history.
	rep, err := repoquality.CheckRepository(context.Background(), repoquality.Options{
		Root:              dir,
		LinearHistoryBase: anchorSHA,
		CheckGitHistory:   true,
	})
	if err != nil || len(rep.Diagnostics) == 0 {
		t.Fatalf("expected synthetic merge without GEOROUTE_PR_HEAD_SHA to fail, err=%v diags=%v", err, rep.Diagnostics)
	}

	// With PullRequestHeadSHA set (matching ci.yml job-level env), linear PR branch passes cleanly.
	repOK, err := repoquality.CheckRepository(context.Background(), repoquality.Options{
		Root:               dir,
		LinearHistoryBase:  anchorSHA,
		PullRequestHeadSHA: prHeadSHA,
		CheckGitHistory:    true,
	})
	if err != nil || len(repOK.Diagnostics) != 0 {
		t.Fatalf("expected synthetic merge with PullRequestHeadSHA to pass, err=%v diags=%v", err, repOK.Diagnostics)
	}
}
