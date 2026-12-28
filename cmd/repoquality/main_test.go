package main

import (
	"bytes"
	"context"
	"go/build"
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
		{"-coverage-profile"},
		{"-coverage-profile="},
		{"-coverage-profile", " "},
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
	writeCommands(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Doc\n\n```\nbad\n```\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "go.mod", "cmd", "README.md")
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

func TestCoverageCLI(t *testing.T) {
	name := filepath.Join(t.TempDir(), "coverage.out")
	var out, stderr bytes.Buffer
	args := []string{"-root=../..", "-coverage-profile", name}
	if code := run(args, &out, &stderr); code != 1 || !strings.Contains(stderr.String(), "open coverage profile") {
		t.Fatalf("missing profile: exit %d, %s", code, stderr.String())
	}
	const row = "github.com/ioplane/georoute/internal/app/app.go:1.1,2.1 10 0\n"
	if err := os.WriteFile(name, []byte("mode: atomic\n"+row), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := run(args, &out, &stderr); code != 1 || !strings.Contains(stderr.String(), "missing statement coverage") ||
		!strings.Contains(out.String(), "internal/app: 0.00%") || !strings.Contains(stderr.String(), "floor ") {
		t.Fatalf("incomplete profile: exit %d, stdout=%s stderr=%s", code, out.String(), stderr.String())
	}

	files, err := exec.CommandContext(t.Context(), "git", "-C", "../..",
		"-c", "safe.directory=*", "-c", "core.fsmonitor=false", "ls-files", "-z", "*.go").Output()
	if err != nil {
		t.Fatal(err)
	}
	var profile strings.Builder
	profile.WriteString("mode: atomic\n")
	for file := range strings.SplitSeq(strings.TrimSuffix(string(files), "\x00"), "\x00") {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		match, matchErr := build.Default.MatchFile(filepath.Join("../..", filepath.Dir(file)), filepath.Base(file))
		if matchErr != nil {
			t.Fatalf("match %s: %v", file, matchErr)
		}
		if match {
			profile.WriteString("github.com/ioplane/georoute/" + file + ":1.1,2.1 1 1\n")
		}
	}
	if err = os.WriteFile(name, []byte(profile.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := run(args, &out, &stderr); code != 0 || !strings.Contains(out.String(), "internal/app: 100.00%") ||
		!strings.Contains(out.String(), "repoquality ok:") {
		t.Fatalf("passing profile: exit %d, stdout=%s stderr=%s", code, out.String(), stderr.String())
	}

	const missing = "internal/app/nonexistent.go"
	profile.WriteString("github.com/ioplane/georoute/" + missing + ":1.1,2.1 10000 1\n")
	if err = os.WriteFile(name, []byte(profile.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	stderr.Reset()
	if code := run(args, &out, &stderr); code != 1 || !strings.Contains(stderr.String(), missing) || out.Len() != 0 {
		t.Fatalf("untracked file: exit %d, stdout=%s stderr=%s", code, out.String(), stderr.String())
	}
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
	writeCommands(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Doc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "go.mod", "cmd", "README.md")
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

func writeCommands(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/ioplane/georoute\n\ngo 1.27.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"grctl", "georoute"} {
		path := filepath.Join(dir, "cmd", name)
		if err := os.MkdirAll(path, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
